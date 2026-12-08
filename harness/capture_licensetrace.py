# capture_licensetrace.py -- GDB script (run via: gdb -q -batch -x this)
#
# PURPOSE
#   Find why an Office 2010 application on Windows 2000 reports "Microsoft Office
#   Professional Plus 2010 cannot verify the license for this product" (and paints
#   "non-commercial use (Product Activation Failed)" in its caption) although the
#   Office Software Protection Platform service reports the SKU in its valid grace
#   period (event 1003, OSPP.VBS /dstatus: ---OOB_GRACE---, 0x4004F00C).
#
# METHOD
#   1. Wait for the target process (TARGET_IMAGE, default WINWORD.EXE) to start: its
#      first thread enters ntdll!LdrInitializeThunk; take its CR3.
#   2. In that process only (GDB evaluates "$cr3 == X"), break on:
#        * every export of the licensing client osppc.dll (the SL* API, which talks to
#          osppsvc over RPC) -- log arguments and the HRESULT each call returns;
#        * kernel32!GetProcAddress -- log every lookup that fails (a delay-load or a
#          run-time binding to a Windows XP-only export);
#        * kernel32!LoadLibraryExW (LoadLibraryW/A end there) -- log name and result;
#        * kernel32!RaiseException -- log the code; decode delay-load failures
#          (0xC06D007E module not found / 0xC06D007F procedure not found);
#        * wintrust!WinVerifyTrust -- log the file and the result;
#        * ntdll!KiUserExceptionDispatcher -- every other exception (access
#          violations and the like): code, address and the call chain at the fault;
#        * kernel32!UnhandledExceptionFilter -- the exception nothing handled (the
#          one behind an application's "has encountered a problem and needs to
#          close" report): code, address, C++ type, and the call chain at the
#          fault, read from the CONTEXT the system passes.
#   3. Returns are caught with one temporary breakpoint per pending call, keyed by
#      (thread, return address), so concurrent threads do not hide each other.
#
# SWITCHES (environment): TRACE_TARGET (the image name), TRACE_LOADER=0 (no
# GetProcAddress / LoadLibraryExW breakpoints), TRACE_LICENSING=0 (no osppc /
# WinVerifyTrust / CryptoAPI / ExAdvapi breakpoints -- for a crash hunt in an
# application: a software breakpoint in a shared DLL stops the whole machine
# whichever process hits it, and the licensing service calls CryptoAPI
# constantly), TRACE_EXADVAPI=0, TRACE_WATCH, TRACE_PROBES (below).
#
# All addresses are the preferred bases of the DLLs deployed in the test image
# (Windows 2000 has no ASLR): read from the files with pefile.

import sys, time, os
sys.path.insert(0, "/home/claude/vm")
from gdbtrace_common import *

TARGET_IMAGE = os.environ.get("TRACE_TARGET", "WINWORD.EXE").upper()
OUTPUT_LIMIT_OK_GETPROC = int(os.environ.get("TRACE_GETPROC_OK_LINES", "0"))

LDR_INITIALIZE_THUNK = 0x77f88048      # ntdll (base 0x77f80000)
KERNEL32_GETPROCADDRESS = 0x7c590cab   # kernel32 (augmented, base 0x7c570000)
KERNEL32_LOADLIBRARYEXW = 0x7c590549
KERNEL32_RAISEEXCEPTION = 0x7c59bbe9
KERNEL32_EXITPROCESS = 0x7c5969be
KERNEL32_UNHANDLEDEXCEPTIONFILTER = 0x7c59bd28   # called for an exception no handler took
NTDLL_KIUSEREXCEPTIONDISPATCHER = 0x77f91bb8     # every exception, hardware or software, as
                                                 # the kernel hands it to user mode
# Exceptions that are notifications, not errors: OutputDebugString's, Visual C++'s
# thread naming. C++ throws are logged at RaiseException with their throw site.
NOTIFICATION_EXCEPTIONS = (0x40010006, 0x406D1388, CXX_EXCEPTION_CODE)
KERNEL32_OUTPUTDEBUGSTRINGA = 0x7c57f79d   # OutputDebugStringW converts and calls it
NTDLL_NTTERMINATEPROCESS = 0x77f88e6c
MSO_LOW, MSO_HIGH = 0x39000000, 0x3a1de000  # MSO.DLL image (ImageBase + SizeOfImage)
WINTRUST_WINVERIFYTRUST = 0x7693b401   # wintrust (base 0x76930000)

OSPPC_EXPORTS = {                      # osppc.dll 14.0 (base 0x6be90000)
    0x6bea60ea: "SLCallServer", 0x6be9365d: "SLClose", 0x6be9f837: "SLConsumeRight",
    0x6bea3b72: "SLDepositOfflineConfirmationId", 0x6bea10e3: "SLFireEvent",
    0x6bea0381: "SLGenerateOfflineInstallationId", 0x6bea10b8: "SLGetApplicationInformation",
    0x6be9af08: "SLGetApplicationPolicy", 0x6be98da9: "SLGetAuthenticationResult",
    0x6bea3633: "SLGetEncryptedPIDEx", 0x6bea29b0: "SLGetGenuineInformation",
    0x6bea13df: "SLGetInstalledProductKeyIds", 0x6bea0bba: "SLGetLicense",
    0x6bea0751: "SLGetLicenseFileId", 0x6bea0e1c: "SLGetLicenseInformation",
    0x6bea0e47: "SLGetLicensingStatusInformation", 0x6bea0986: "SLGetPKeyId",
    0x6bea0df1: "SLGetPKeyInformation", 0x6bea1047: "SLGetPolicyInformation",
    0x6bea1071: "SLGetPolicyInformationDWORD", 0x6bea0dc6: "SLGetProductSkuInformation",
    0x6bea05a1: "SLGetSLIDList", 0x6bea1095: "SLGetServiceInformation",
    0x6bea005f: "SLInstallLicense", 0x6be9fc21: "SLInstallProofOfPurchase",
    0x6be9f9d3: "SLInstallProofOfPurchaseEx", 0x6bea2d0d: "SLIsGenuineLocalEx",
    0x6bea5321: "SLLoadApplicationPolicies", 0x6be99a57: "SLOpen",
    0x6bea25dc: "SLPersistApplicationPolicies", 0x6bea2419: "SLPersistRTSPayloadOverride",
    0x6bea12be: "SLReArm", 0x6bea51d5: "SLRegisterEvent", 0x6be9e253: "SLRegisterPlugin",
    0x6bea2b6a: "SLSetAuthenticationData", 0x6bea1674: "SLSetCurrentProductKey",
    0x6bea27aa: "SLSetGenuineInformation", 0x6bea01fd: "SLUninstallLicense",
    0x6be9feb1: "SLUninstallProofOfPurchase", 0x6be9e52e: "SLUnloadApplicationPolicies",
    0x6bea4131: "SLUnregisterEvent", 0x6be9e398: "SLUnregisterPlugin",
    0x6bea1dfd: "SLpAuthenticateGenuineTicketResponse", 0x6be98a9a: "SLpBeginGenuineTicketTransaction",
    0x6bea3493: "SLpDepositTokenActivationResponse", 0x6bea321e: "SLpGenerateTokenActivationChallenge",
    0x6bea1a6a: "SLpGetGenuineBlob", 0x6bea1de4: "SLpGetGenuineLocal",
    0x6bea17d5: "SLpGetLicenseAcquisitionInfo", 0x6bea2185: "SLpGetMSPidInformation",
    0x6be98be6: "SLpGetMachineUGUID", 0x6bea2fc6: "SLpGetTokenActivationGrantInfo",
    0x6bea1fa9: "SLpVLActivateProduct",
}

START = time.time()
def stamp():
    return "%7.2f" % (time.time() - START)

def arg(stack_pointer, n):
    return read_u32(stack_pointer + 4 * n)

def guid_text(address):
    raw = read_bytes(address, 16) if address else None
    if not raw or len(raw) != 16:
        return "NULL" if not address else "?"
    d1, d2, d3 = struct.unpack("<IHH", raw[:8])
    return "%08x-%04x-%04x-%s-%s" % (d1, d2, d3, raw[8:10].hex(), raw[10:16].hex())

def ansi_text(address, limit=80):
    if not address:
        return "NULL"
    raw = read_bytes(address, limit)
    if not raw:
        return "?"
    return raw.split(b"\x00", 1)[0].decode("latin-1")

def wide_text(address, limit=120):
    if not address:
        return "NULL"
    raw = read_bytes(address, limit * 2)
    if not raw:
        return "?"
    text = raw.decode("utf-16-le", "replace")
    return text.split("\x00", 1)[0]

def image_path_of_current_process():
    """ImagePathName from the PEB; handles the not-yet-normalized parameter block a
    new process has when its first thread enters LdrInitializeThunk (Buffer is then an
    offset from the block, RTL_USER_PROC_PARAMS_NORMALIZED clear)."""
    teb = current_thread_teb()
    peb = read_u32(teb + TEB_PEB) if teb else 0
    params = read_u32(peb + PEB_PROCESS_PARAMS) if peb else 0
    if not params:
        return ""
    flags = read_u32(params + 0x08)
    length = read_u16(params + PARAMS_IMAGE_LENGTH)
    buffer = read_u32(params + PARAMS_IMAGE_BUFFER)
    if not (flags & 1):
        buffer += params
    if not buffer or not (0 < length <= 0x400):
        return ""
    raw = read_bytes(buffer, length)
    return raw.decode("utf-16-le", "replace") if raw else ""

def describe_sl_call(name, sp):
    """Arguments of the SL* calls MSO makes (sl.h / slpublic.h prototypes)."""
    if name == "SLOpen":
        return "phSLC=0x%x" % arg(sp, 1)
    if name in ("SLConsumeRight",):
        return "app=%s sku=%s right=%r" % (guid_text(arg(sp, 2)), guid_text(arg(sp, 3)), wide_text(arg(sp, 4)))
    if name == "SLGetLicensingStatusInformation":
        return "app=%s sku=%s right=%r" % (guid_text(arg(sp, 2)), guid_text(arg(sp, 3)), wide_text(arg(sp, 4)))
    if name in ("SLGetPolicyInformation", "SLGetPolicyInformationDWORD", "SLGetServiceInformation"):
        return "name=%r" % wide_text(arg(sp, 2))
    if name == "SLGetApplicationPolicy":
        return "ctx=0x%x name=%r" % (arg(sp, 1), wide_text(arg(sp, 2)))
    if name in ("SLGetProductSkuInformation", "SLGetApplicationInformation", "SLGetPKeyInformation",
                "SLGetLicenseInformation"):
        return "id=%s name=%r" % (guid_text(arg(sp, 2)), wide_text(arg(sp, 3)))
    if name == "SLGetSLIDList":
        return "queryType=%d query=%s returnType=%d" % (arg(sp, 2), guid_text(arg(sp, 3)), arg(sp, 4))
    if name == "SLLoadApplicationPolicies":
        return "app=%s sku=%s flags=0x%x" % (guid_text(arg(sp, 1)), guid_text(arg(sp, 2)), arg(sp, 3))
    if name == "SLIsGenuineLocalEx":
        return "app=%s sku=%s" % (guid_text(arg(sp, 1)), guid_text(arg(sp, 2)))
    if name == "SLGetInstalledProductKeyIds":
        return "app=%s sku=%s" % (guid_text(arg(sp, 2)), guid_text(arg(sp, 3)))
    return "a1=0x%x a2=0x%x a3=0x%x a4=0x%x" % (arg(sp, 1), arg(sp, 2), arg(sp, 3), arg(sp, 4))

def describe_crypto_call(name, sp):
    if name.startswith("Ex:"):
        name = name[3:]
    if name in ("CryptEncrypt", "CryptDecrypt"):
        length_pointer = arg(sp, 6)
        data = read_bytes(arg(sp, 5), 32) if arg(sp, 5) else None
        return "key=0x%x hash=0x%x final=%d flags=0x%x len=%d data=%s" % (
            arg(sp, 1), arg(sp, 2), arg(sp, 3), arg(sp, 4), read_u32(length_pointer) if length_pointer else -1,
            data.hex() if data else "-")
    if name == "CryptExportKey":
        return "key=0x%x wrap=0x%x type=%d flags=0x%x" % (arg(sp, 1), arg(sp, 2), arg(sp, 3), arg(sp, 4))
    if name == "CryptGenKey":
        return "prov=0x%x alg=0x%x flags=0x%x" % (arg(sp, 1), arg(sp, 2), arg(sp, 3))
    if name in ("CryptAcquireContextW", "CryptAcquireContextA"):
        text = wide_text if name.endswith("W") else ansi_text
        return "container=%r provider=%r type=%d flags=0x%x" % (
            text(arg(sp, 2)), text(arg(sp, 3)), arg(sp, 4), arg(sp, 5))
    if name == "CryptCreateHash":
        return "prov=0x%x alg=0x%x key=0x%x" % (arg(sp, 1), arg(sp, 2), arg(sp, 3))
    if name == "CryptImportKey":
        blob = arg(sp, 2)
        return "prov=0x%x blob(type=%d ver=%d alg=0x%x) len=%d pubkey=0x%x flags=0x%x" % (
            arg(sp, 1), read_bytes(blob, 1)[0] if blob else -1, (read_bytes(blob + 1, 1) or b"\xff")[0],
            read_u32(blob + 4), arg(sp, 3), arg(sp, 4), arg(sp, 5))
    if name in ("CryptVerifySignatureW", "CryptVerifySignatureA"):
        return "hash=0x%x siglen=%d pubkey=0x%x flags=0x%x" % (arg(sp, 1), arg(sp, 3), arg(sp, 4), arg(sp, 6))
    if name in ("CryptImportPublicKeyInfo", "CryptImportPublicKeyInfoEx"):
        info = arg(sp, 3)
        return "prov=0x%x enc=0x%x oid=%r" % (arg(sp, 1), arg(sp, 2), ansi_text(read_u32(info)) if info else "?")
    if name in ("CryptGetHashParam", "CryptSetHashParam", "CryptGetKeyParam", "CryptSetKeyParam",
                "CryptGetProvParam"):
        return "handle=0x%x param=%d" % (arg(sp, 1), arg(sp, 2))
    if name in ("CryptDecrypt", "CryptEncrypt"):
        return "key=0x%x hash=0x%x final=%d flags=0x%x" % (arg(sp, 1), arg(sp, 2), arg(sp, 3), arg(sp, 4))
    if name == "CryptHashCertificate":
        return "prov=0x%x alg=0x%x" % (arg(sp, 1), arg(sp, 2))
    return "a1=0x%x a2=0x%x a3=0x%x" % (arg(sp, 1), arg(sp, 2), arg(sp, 3))

def describe_sl_result(name, call, result):
    """Out parameters worth seeing once a call has succeeded."""
    if result != 0:
        return ""
    sp = call["sp"]
    if name == "SLGetPolicyInformationDWORD":
        return " value=0x%x" % read_u32(arg(sp, 3))
    if name == "SLGetLicensingStatusInformation":
        count = read_u32(arg(sp, 5))
        array = read_u32(arg(sp, 6))
        parts = []
        for index in range(min(count, 8)):
            entry = array + 40 * index
            parts.append("{sku=%s status=%d grace=%d min/%d days hr=0x%08x}" % (
                guid_text(entry), read_u32(entry + 16), read_u32(entry + 20), read_u32(entry + 24),
                read_u32(entry + 28)))
        return " count=%d %s" % (count, " ".join(parts))
    if name in ("SLGetPolicyInformation", "SLGetServiceInformation", "SLGetApplicationPolicy"):
        # (hSLC/ctx, name, peType, pcbValue, ppbValue)
        data_type = read_u32(arg(sp, 3)); size = read_u32(arg(sp, 4)); data = read_u32(arg(sp, 5))
        preview = read_bytes(data, min(size, 32)) if data else None
        return " type=%d size=%d data=%s" % (data_type, size, preview.hex() if preview else "?")
    if name in ("SLGetProductSkuInformation", "SLGetApplicationInformation", "SLGetPKeyInformation"):
        data_type = read_u32(arg(sp, 4)); size = read_u32(arg(sp, 5)); data = read_u32(arg(sp, 6))
        preview = read_bytes(data, min(size, 48)) if data else None
        text = ""
        if data_type == 1 and preview:          # SL_DATA_SZ
            text = " %r" % preview.decode("utf-16-le", "replace").split("\x00")[0]
        return " type=%d size=%d%s" % (data_type, size, text)
    if name == "SLGetSLIDList":
        count = read_u32(arg(sp, 5)); ids = read_u32(arg(sp, 6))
        return " count=%d first=%s" % (count, guid_text(ids) if count else "-")
    return ""

def mso_return_addresses(stack_pointer, depth=0x600, limit=12):
    """Heuristic call chain: stack words that point into MSO.DLL's image."""
    raw = read_bytes(stack_pointer, depth) or b""
    found = []
    for offset in range(0, len(raw) - 3, 4):
        value = struct.unpack_from("<I", raw, offset)[0]
        if MSO_LOW + 0x1000 <= value < MSO_HIGH:
            found.append("%08x" % value)
            if len(found) >= limit:
                break
    return " ".join(found)

def frame_chain(limit=40):
    """Return addresses along the EBP frame chain (MSO and Windows keep frame pointers):
    [ebp] = caller's ebp, [ebp+4] = return address."""
    frames = []
    ebp = register("ebp")
    esp = register("esp")
    for _ in range(limit):
        if not (esp <= ebp < esp + 0x100000) or ebp & 3:
            break
        ret = read_u32(ebp + 4)
        if not ret:
            break
        frames.append("%08x" % ret)
        next_ebp = read_u32(ebp)
        if next_ebp <= ebp:
            break
        ebp = next_ebp
    return " ".join(frames)

def resume():
    """Continue the guest quietly (GDB prints every internal breakpoint stop otherwise)."""
    gdb.execute("continue", to_string=True)

gdb.execute("set pagination off")
gdb.execute("set confirm off")
gdb.execute("target remote :1234")
emit("%s CONNECTED; waiting for %s to start\n" % (stamp(), TARGET_IMAGE))

# Find the target: a new process (its first thread enters LdrInitializeThunk)
# or, with TRACE_ATTACH=1, one already running (the next time any of its
# threads calls kernel32!GetTickCount, which every GUI program does often).
KERNEL32_GETTICKCOUNT = 0x7c57edd2
ATTACH = os.environ.get("TRACE_ATTACH", "0") == "1"
probe_address = KERNEL32_GETTICKCOUNT if ATTACH else LDR_INITIALIZE_THUNK
thread_start = gdb.Breakpoint("*0x%x" % probe_address, internal=True)
target_cr3 = 0
while not target_cr3:
    resume()
    if register("pc") != probe_address:
        continue
    image = image_path_of_current_process()
    if image.upper().endswith(TARGET_IMAGE):
        target_cr3 = register("cr3")
        emit("%s %s %s: cr3=0x%x image=%s\n" % (stamp(), TARGET_IMAGE, "found" if ATTACH else "started",
                                               target_cr3, image))
thread_start.delete()

condition = "$cr3 == 0x%x" % target_cr3
entry_points = {}
def arm(address, label, hardware=False):
    bp = gdb.Breakpoint("*0x%x" % address, internal=True,
                        type=gdb.BP_HARDWARE_BREAKPOINT if hardware else gdb.BP_BREAKPOINT)
    bp.condition = condition
    entry_points[address] = label

TRACE_LOADER = os.environ.get("TRACE_LOADER", "1") == "1"
if TRACE_LOADER:
    arm(KERNEL32_GETPROCADDRESS, "GetProcAddress")
    arm(KERNEL32_LOADLIBRARYEXW, "LoadLibraryExW")
arm(KERNEL32_RAISEEXCEPTION, "RaiseException")
arm(KERNEL32_UNHANDLEDEXCEPTIONFILTER, "UnhandledExceptionFilter")
arm(NTDLL_KIUSEREXCEPTIONDISPATCHER, "KiUserExceptionDispatcher")
arm(KERNEL32_EXITPROCESS, "ExitProcess")
arm(KERNEL32_OUTPUTDEBUGSTRINGA, "OutputDebugStringA")
arm(NTDLL_NTTERMINATEPROCESS, "NtTerminateProcess")
TRACE_LICENSING = os.environ.get("TRACE_LICENSING", "1") == "1"
if TRACE_LICENSING:
    arm(WINTRUST_WINVERIFYTRUST, "WinVerifyTrust", hardware=True)
    for address, name in OSPPC_EXPORTS.items():
        arm(address, name, hardware=True)
# CryptoAPI (native Windows 2000 advapi32, base 0x7c2d0000; crypt32 base 0x7c740000).
# BOOL functions: a FALSE return is a failure, logged with GetLastError.
CRYPTO_APIS = {
    0x7c2df311: ("CryptAcquireContextW", True), 0x7c2decb1: ("CryptAcquireContextA", True),
    0x7c2e662d: ("CryptReleaseContext", False), 0x7c2e3ab9: ("CryptDestroyKey", False),
    0x7c2e1869: ("CryptSetKeyParam", False), 0x7c304e11: ("CryptGetKeyParam", False),
    0x7c2e8cf7: ("CryptGenRandom", False), 0x7c2e2171: ("CryptEncrypt", False),
    0x7c2e1f97: ("CryptDecrypt", False), 0x7c2e1636: ("CryptGenKey", False),
    0x7c2df5ae: ("CryptGetProvParam", False), 0x7c2de97e: ("CryptImportKey", False),
    0x7c2e1a8f: ("CryptExportKey", False), 0x7c304cc1: ("CryptDuplicateKey", False),
    0x7c2e1ce0: ("CryptHashData", False), 0x7c3051e1: ("CryptSignHashW", False),
    0x7c2e39f0: ("CryptDestroyHash", False), 0x7c2e1b78: ("CryptCreateHash", True),
    0x7c3052e1: ("CryptVerifySignatureW", True), 0x7c2e1ddf: ("CryptGetHashParam", False),
    0x7c305206: ("CryptSignHashA", False), 0x7c2deb29: ("CryptVerifySignatureA", True),
    0x7c2e20ad: ("CryptSetHashParam", False), 0x7c2e1729: ("CryptDeriveKey", False),
    0x7c304ef1: ("CryptGetUserKey", False),
    0x7c75722e: ("CryptImportPublicKeyInfo", True), 0x7c757250: ("CryptImportPublicKeyInfoEx", True),
    0x7c74fa96: ("CryptHashCertificate", False), 0x7c752e5c: ("CryptMsgOpenToDecode", False),
    0x7c75280c: ("CryptMsgUpdate", False), 0x7c751e13: ("CryptMsgGetParam", False),
    0x7c757c47: ("CryptMsgControl", False), 0x7c757f67: ("CertGetCertificateChain", False),
    0x7c772ad7: ("CryptVerifyCertificateSignature", True),
}
# ExAdvapi's dispatcher entry points: the augmented advapi32 forwards its
# CryptoAPI exports to ExAdvapi.dll, so importers call these addresses directly,
# and calls on PROV_RSA_AES handles never reach the native code above. Logged
# as "Ex:<name>". The addresses change with every build, so they are read from
# the ExAdvapi.dll that is installed in the guest (its "ExAdvapiCrypt*" exports
# at the DLL's preferred base; Windows 2000 has no ASLR):
#   TRACE_EXADVAPI_DLL  host copy of that DLL (default: the repository build)
#   TRACE_EXADVAPI=0    do not trace the dispatcher at all
EXADVAPI_DLL = os.environ.get("TRACE_EXADVAPI_DLL", "/home/claude/w2k-xp-wrappers/build/ExAdvapi.dll")

def exadvapi_dispatcher_addresses(dll_path):
    """{run-time address: "CryptXxx"} for every ExAdvapiCryptXxx export of dll_path."""
    import pefile
    image = pefile.PE(dll_path, fast_load=True)
    image.parse_data_directories(
        directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
    base = image.OPTIONAL_HEADER.ImageBase
    addresses = {}
    for symbol in image.DIRECTORY_ENTRY_EXPORT.symbols:
        name = symbol.name.decode("ascii") if symbol.name else ""
        if name.startswith("ExAdvapiCrypt") and not symbol.forwarder:
            addresses[base + symbol.address] = name[len("ExAdvapi"):]
    return addresses

TRACE_EXADVAPI = TRACE_LICENSING and os.environ.get("TRACE_EXADVAPI", "1") == "1"
if TRACE_EXADVAPI:
    EXADVAPI_CRYPTO = exadvapi_dispatcher_addresses(EXADVAPI_DLL)
    emit("%s ExAdvapi dispatcher: %d entry points from %s\n" % (stamp(), len(EXADVAPI_CRYPTO), EXADVAPI_DLL))
    for address, name in EXADVAPI_CRYPTO.items():
        CRYPTO_APIS[address] = ("Ex:" + name, True)
if TRACE_LICENSING:
    for address, (name, always) in CRYPTO_APIS.items():
        arm(address, name)

# Optional write watchpoints (TRACE_WATCH="0xADDR[,0xADDR...]"): every write to
# one of these 32-bit cells in the target is logged with the writing code's
# frame chain -- e.g. MSO's license-validation result [this+0xe8].
WATCHED_CELLS = [int(text, 16) for text in os.environ.get("TRACE_WATCH", "").split(",") if text.strip()]
watchpoints = {}
for cell in WATCHED_CELLS:
    wp = gdb.Breakpoint("*(unsigned int *)0x%x" % cell, type=gdb.BP_WATCHPOINT, wp_class=gdb.WP_WRITE,
                        internal=True)
    wp.condition = condition
    watchpoints[cell] = wp
emit("%s watching %d cell(s): %s\n" % (stamp(), len(WATCHED_CELLS), " ".join("0x%x" % c for c in WATCHED_CELLS)))
watched_values = {cell: None for cell in WATCHED_CELLS}

# MSO's license-state decision (MSO.DLL 14.0.4760.1000): F(this, arg) at 0x39042b5c shows
# "cannot verify the license" (0x39a8362c) when [[this+0xdc]+8] == 1 or [this+0xe8] < 0.
MSO_PROBES = {0x39042b5c: "MsoLicenseDecision"}
for address, name in MSO_PROBES.items():
    arm(address, name, hardware=True)

# Optional entry probes (TRACE_PROBES="0xADDR=label[,0xADDR=label...]"): each hit
# logs ecx (a C++ "this"), the first four stack arguments -- with the UTF-16 text
# an argument points at, when it does -- and the call chain. Hardware breakpoints,
# so a probe may name code in a DLL the target has not loaded yet.
EXTRA_PROBES = {}
for item in os.environ.get("TRACE_PROBES", "").split(","):
    if "=" in item:
        address_text, probe_label = item.split("=", 1)
        EXTRA_PROBES[int(address_text, 16)] = probe_label.strip()
for address, name in EXTRA_PROBES.items():
    arm(address, "probe:" + name, hardware=True)

def printable_wide_text(address, limit=60):
    """The UTF-16 text at address when it looks like text (two or more
    printable characters), else ""."""
    if address < 0x10000:
        return ""
    text = wide_text(address, limit)
    if text and text != "?" and len(text) >= 2 and all(32 <= ord(c) < 0xfffe for c in text):
        return text
    return ""

def describe_pointer(value):
    """A pointer argument: the text it points at, or its first four dwords
    (each followed by the text IT points at, when it does) -- enough to read
    a string object or an error object without knowing its layout."""
    text = printable_wide_text(value)
    if text:
        return " %r" % text
    if value < 0x10000:
        return ""
    raw = read_bytes(value, 16)
    if not raw or len(raw) != 16:
        return ""
    words = struct.unpack("<4I", raw)
    shown = []
    for word in words:
        inner = printable_wide_text(word)
        shown.append("%08x%s" % (word, (" %r" % inner) if inner else ""))
    return " [" + " ".join(shown) + "]"

def describe_probe_arguments(sp):
    """ecx, the first four stack arguments as seen at a function's entry, and
    -- for a probe inside a function with an EBP frame -- that function's own
    first two arguments, [ebp+8] and [ebp+0xc]."""
    parts = ["ecx=0x%x%s" % (register("ecx"), describe_pointer(register("ecx")))]
    for index in range(1, 5):
        value = arg(sp, index)
        parts.append("a%d=0x%x%s" % (index, value, describe_pointer(value)))
    frame = register("ebp")
    for offset in (8, 0xc):
        value = read_u32(frame + offset)
        parts.append("[ebp+%d]=0x%x%s" % (offset, value, describe_pointer(value)))
    return " ".join(parts)
emit("%s armed %d entry breakpoints in the target\n" % (stamp(), len(entry_points)))

CRYPTO_LABELS = {name: always for (name, always) in CRYPTO_APIS.values()}
pending = {}            # (teb, return address) -> list of calls (innermost last)
return_breakpoints = {} # return address -> gdb.Breakpoint
getproc_ok_lines = 0

def push_pending(label, sp, details):
    ret = read_u32(sp)
    key = (current_thread_teb(), ret)
    pending.setdefault(key, []).append({"label": label, "sp": sp, "details": details})
    if ret not in return_breakpoints:
        bp = gdb.Breakpoint("*0x%x" % ret, internal=True)
        bp.condition = condition
        return_breakpoints[ret] = bp

def pop_pending(pc):
    key = (current_thread_teb(), pc)
    calls = pending.get(key)
    if not calls:
        return None
    esp = register("esp")
    # the call whose stack frame this return unwinds (stdcall: esp > entry sp)
    for index in range(len(calls) - 1, -1, -1):
        if esp > calls[index]["sp"]:
            call = calls.pop(index)
            break
    else:
        return None
    if not calls:
        del pending[key]
    if not any(k[1] == pc for k in pending):
        bp = return_breakpoints.pop(pc, None)
        if bp is not None:
            bp.delete()
    return call

exited = False
for _ in range(400000):
    try:
        resume()
    except gdb.error as error:
        emit("%s gdb error: %s\n" % (stamp(), error))
        break
    pc = register("pc")
    if register("cr3") != target_cr3:
        continue
    sp = register("esp")
    for cell in WATCHED_CELLS:
        value = read_u32(cell)
        if value != watched_values[cell]:
            emit("%s WRITE [0x%x] = 0x%08x (was %s) at pc=0x%08x frames: %s\n" % (
                stamp(), cell, value, "?" if watched_values[cell] is None else "0x%08x" % watched_values[cell],
                pc, frame_chain(16)))
            watched_values[cell] = value
    label = entry_points.get(pc)
    if label is None:
        call = pop_pending(pc)
        if call is None:
            continue
        result = register("eax")
        label = call["label"]
        if label == "GetProcAddress":
            if result == 0 or getproc_ok_lines < OUTPUT_LIMIT_OK_GETPROC:
                if result:
                    getproc_ok_lines += 1
                emit("%s %s GetProcAddress %s -> 0x%x lastErr=%d\n" % (
                    stamp(), "FAIL" if result == 0 else " ok ", call["details"], result, current_last_error()))
        elif label == "LoadLibraryExW":
            emit("%s %s LoadLibraryExW %s -> 0x%x lastErr=%d\n" % (
                stamp(), "FAIL" if result == 0 else " ok ", call["details"], result, current_last_error()))
        elif label in CRYPTO_LABELS:
            if result == 0 or CRYPTO_LABELS[label]:
                extra = ""
                plain = label[3:] if label.startswith("Ex:") else label
                if result and plain in ("CryptAcquireContextW", "CryptAcquireContextA"):
                    extra = " handle=0x%x" % read_u32(arg(call["sp"], 1))
                if result and plain == "CryptCreateHash":
                    extra = " hash=0x%x" % read_u32(arg(call["sp"], 5))
                if result and plain in ("CryptGenKey", "CryptImportKey"):
                    extra = " key=0x%x" % read_u32(arg(call["sp"], 4 if plain == "CryptGenKey" else 6))
                if result and plain in ("CryptDecrypt", "CryptEncrypt"):
                    length = read_u32(arg(call["sp"], 6))
                    out = read_bytes(arg(call["sp"], 5), min(length, 64)) if arg(call["sp"], 5) else None
                    extra = " outlen=%d out=%s" % (length, out.hex() if out else "-")
                emit("%s %s %s(%s) -> %d lastErr=0x%x%s\n" % (
                    stamp(), "FAIL" if result == 0 else " ok ", label, call["details"], result,
                    current_last_error(), extra))
        elif label == "WinVerifyTrust":
            emit("%s %s WinVerifyTrust %s -> 0x%08x\n" % (
                stamp(), "FAIL" if result else " ok ", call["details"], result))
        else:
            emit("%s %s %s(%s) -> 0x%08x%s\n" % (
                stamp(), "FAIL" if result & 0x80000000 else " ok ", label, call["details"], result,
                describe_sl_result(label, call, result)))
        continue

    if label == "GetProcAddress":
        module = arg(sp, 1); name = arg(sp, 2)
        details = "(module=0x%x, %s)" % (module, ("#%d" % name) if name < 0x10000 else repr(ansi_text(name)))
        push_pending(label, sp, details)
    elif label == "LoadLibraryExW":
        module_name = wide_text(arg(sp, 1))
        if "ALRTINTL" in module_name.upper():   # MSO loads its alert strings to show an alert
            emit("%s ALERT about to be shown; caller=0x%08x frames: %s\n" % (stamp(), read_u32(sp), frame_chain()))
        push_pending(label, sp, "(%r, flags=0x%x)" % (module_name, arg(sp, 3)))
    elif label == "OutputDebugStringA":
        emit("%s OutputDebugString %r caller=0x%08x mso=[%s]\n" % (
            stamp(), ansi_text(arg(sp, 1), 240), read_u32(sp), mso_return_addresses(sp, 0x200, 4)))
    elif label == "NtTerminateProcess":
        emit("%s NtTerminateProcess(handle=0x%x, status=0x%x) caller=0x%08x\n" % (
            stamp(), arg(sp, 1), arg(sp, 2), read_u32(sp)))
        emit("      called from: %s\n" % " ".join(call_return_addresses(sp, loaded_modules(), limit=24)))
        if arg(sp, 1) in (0xffffffff, 0):
            exited = True
            break
    elif label == "RaiseException":
        code = arg(sp, 1); count = arg(sp, 3); args = arg(sp, 4)
        text = ""
        if code == 0x40010006:          # OutputDebugString's own exception: logged above
            continue
        if code in (0xC06D007E, 0xC06D007F) and count >= 1:
            info = read_u32(args)
            by_name = read_u32(info + 0x10); proc = read_u32(info + 0x14)
            text = " delay-load dll=%r proc=%s" % (ansi_text(read_u32(info + 0x0C)),
                                                  repr(ansi_text(proc)) if by_name else "#%d" % proc)
        if code == CXX_EXCEPTION_CODE and count >= 3:
            # ExceptionInformation = {magic, thrown object, _ThrowInfo}
            thrown_object = read_u32(args + 4)
            object_bytes = read_bytes(thrown_object, 16) if thrown_object else None
            text = " C++ %s object=%s" % ("/".join(cxx_exception_type_names(read_u32(args + 8))),
                                          object_bytes.hex() if object_bytes else "?")
        emit("%s RaiseException code=0x%08x caller=0x%08x%s\n" % (stamp(), code, read_u32(sp), text))
        emit("      thrown from: %s\n" % " ".join(
            call_return_addresses(sp, loaded_modules(), skip_names=("KERNEL32.DLL", "NTDLL.DLL"))))
    elif label == "KiUserExceptionDispatcher":
        # [esp] -> EXCEPTION_RECORD, [esp+4] -> CONTEXT (x86)
        record, context = read_u32(sp), read_u32(sp + 4)
        code = read_u32(record)
        if code not in NOTIFICATION_EXCEPTIONS:
            address = read_u32(record + 0x0C)
            count = min(read_u32(record + 0x10), 15)
            parameters = [read_u32(record + 0x14 + 4 * index) for index in range(count)]
            modules = loaded_modules()
            emit("%s EXCEPTION code=0x%08x at %s parameters=%s\n" % (
                stamp(), code, module_offset_text(address, modules), " ".join("%08x" % p for p in parameters)))
            fault_esp = read_u32(context + CONTEXT_ESP) if context else 0
            if fault_esp:
                emit("      at the fault: %s\n" % " ".join(call_return_addresses(fault_esp, modules, limit=24)))
    elif label == "UnhandledExceptionFilter":
        # UnhandledExceptionFilter(EXCEPTION_POINTERS *) -> {EXCEPTION_RECORD *, CONTEXT *}
        pointers = arg(sp, 1)
        record, context = read_u32(pointers), read_u32(pointers + 4)
        code, address = read_u32(record), read_u32(record + 0x0C)
        count = min(read_u32(record + 0x10), 15)
        parameters = [read_u32(record + 0x14 + 4 * index) for index in range(count)]
        modules = loaded_modules()
        text = ""
        if code == CXX_EXCEPTION_CODE and count >= 3:
            text = " C++ %s" % "/".join(cxx_exception_type_names(parameters[2]))
        emit("%s UNHANDLED exception code=0x%08x at %s parameters=%s%s\n" % (
            stamp(), code, module_offset_text(address, modules), " ".join("%08x" % p for p in parameters), text))
        fault_esp = read_u32(context + CONTEXT_ESP) if context else 0
        if fault_esp:
            emit("      at the fault: %s\n" % " ".join(call_return_addresses(fault_esp, modules, limit=24)))
    elif label.startswith("probe:"):
        emit("%s PROBE %s %s lastErr=%d\n" % (stamp(), label[len("probe:"):], describe_probe_arguments(sp),
                                               current_last_error()))
        emit("      called from: %s\n" % " ".join(call_return_addresses(sp, loaded_modules(), limit=14)))
    elif label == "MsoLicenseDecision":
        this = register("ecx")
        inner = read_u32(this + 0xdc)
        emit("%s MsoLicenseDecision this=0x%x arg=0x%x [this+0xe8]=0x%08x [this+0xec]=0x%x "
             "[this+0xdc]=0x%x [[this+0xdc]+8]=0x%x frames: %s\n" % (
                 stamp(), this, arg(sp, 1), read_u32(this + 0xe8), read_u32(this + 0xec), inner,
                 read_u32(inner + 8) if inner else 0, frame_chain(12)))
        raw = read_bytes(this, 0x100) or b""
        for offset in range(0, len(raw), 32):
            emit("      +%03x: %s\n" % (offset, " ".join("%08x" % v for v in struct.unpack_from("<8I", raw, offset))))
        raw = read_bytes(inner, 0x40) if inner else b""
        for offset in range(0, len(raw or b""), 32):
            emit("   dc +%03x: %s\n" % (offset, " ".join("%08x" % v for v in struct.unpack_from("<8I", raw, offset))))
    elif label == "ExitProcess":
        emit("%s ExitProcess(%d / 0x%x) caller=0x%08x\n" % (stamp(), signed(arg(sp, 1)), arg(sp, 1), read_u32(sp)))
        emit("      called from: %s\n" % " ".join(call_return_addresses(sp, loaded_modules(), limit=24)))
        exited = True
        break
    elif label == "WinVerifyTrust":
        data = arg(sp, 3)
        choice = read_u32(data + 0x14); union = read_u32(data + 0x18)
        if choice == 1:
            target = "file=%r" % wide_text(read_u32(union + 4))
        elif choice == 2:
            target = "catalog=%r member=%r" % (wide_text(read_u32(union + 8)), wide_text(read_u32(union + 0x10)))
        else:
            target = "choice=%d" % choice
        push_pending(label, sp, "(action=%s %s ui=%d revocation=%d)" % (
            guid_text(arg(sp, 2)), target, read_u32(data + 0xC), read_u32(data + 0x10)))
    elif label in CRYPTO_LABELS:
        details = describe_crypto_call(label, sp)
        if CRYPTO_LABELS[label]:
            emit("%s  -> %s(%s) caller=0x%08x\n" % (stamp(), label, details, read_u32(sp)))
        push_pending(label, sp, details + " caller=0x%08x" % read_u32(sp))
    else:
        details = describe_sl_call(label, sp)
        emit("%s  -> %s(%s) caller=0x%08x\n" % (stamp(), label, details, read_u32(sp)))
        push_pending(label, sp, details)

emit("%s trace ends (exited=%s, pending=%d)\n" % (stamp(), exited, sum(len(v) for v in pending.values())))
try:
    gdb.execute("delete")
    gdb.execute("detach")
except Exception:
    pass
gdb.execute("quit")
