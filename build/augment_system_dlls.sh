#!/bin/bash
#============================================================================
# augment_system_dlls.sh -- produce the forwarder-augmented system kernel32.dll,
# user32.dll and advapi32.dll for the Windows 2000 Office test image.
#
# Takes the pristine Windows 2000 SP4 system DLLs (extracted from the target
# image) and adds forwarder exports for the XP-era APIs that Office 2010 (and
# other post-2000 software) import by name from the *system* DLLs but that
# Windows 2000 does not provide, plus -- for advapi32 -- a redirect of
# LsaLookupNames so the stock Service Control Manager can resolve the XP service
# accounts LocalService / NetworkService. Each forwarder points at the ExWrapper
# module that genuinely implements the API (ExKernel / ExNtdll / ExUser /
# ExAdvapi). Because kernel32/user32/advapi32 are KnownDLLs, this is the only way
# to make the Windows 2000 loader resolve those imports; see
# tools/extend_pe_exports.py for the mechanics (and the bound-import timestamp,
# export-name-hint and debug-record fix-ups the Windows 2000 loader requires).
#
# Inputs  (pristine, from the image):  $IN_K32  $IN_U32  $IN_ADV
# Outputs (augmented, ready to deploy): $OUT_K32 $OUT_U32 $OUT_ADV
#============================================================================
set -e
cd "$(dirname "$0")"
TOOLS=../tools
IN_K32="${IN_K32:-/tmp/claude-0/imgk/KERNEL32.DLL}"
IN_U32="${IN_U32:-/tmp/claude-0/imgu/USER32.DLL}"
IN_ADV="${IN_ADV:-/tmp/claude-0/imga/ADVAPI32.DLL}"
IN_MSVCRT="${IN_MSVCRT:-/tmp/claude-0/imgm/MSVCRT.DLL}"
IN_RPC="${IN_RPC:-/tmp/claude-0/imgr/RPCRT4.DLL}"
IN_DNS="${IN_DNS:-/tmp/claude-0/imgd/DNSAPI.DLL}"
IN_MSV="${IN_MSV:-/tmp/claude-0/imgv/MSV1_0.DLL}"
OUT_K32="${OUT_K32:-/tmp/claude-0/kernel32_ext.dll}"
OUT_U32="${OUT_U32:-/tmp/claude-0/user32_ext.dll}"
OUT_ADV="${OUT_ADV:-/tmp/claude-0/advapi32_ext.dll}"
OUT_MSVCRT="${OUT_MSVCRT:-/tmp/claude-0/msvcrt_ext.dll}"
OUT_RPC="${OUT_RPC:-/tmp/claude-0/rpcrt4_ext.dll}"
OUT_DNS="${OUT_DNS:-/tmp/claude-0/dnsapi_ext.dll}"
OUT_MSV="${OUT_MSV:-/tmp/claude-0/msv1_0_ext.dll}"

# kernel32 forwarders: XP-only kernel32 APIs Office setup.exe / osetup.dll import.
#   GetModuleHandleEx{W,A}        module-handle lookup with ref-count/addr flags
#   IsWow64Process                WOW64 query (always FALSE on native x86 W2K)
#   Initialize/Interlocked*SList  interlocked singly-linked list family
#   QueryDepthSList               ditto
#   RtlCaptureStackBackTrace      stack walk (lives in ntdll -> ExNtdll)
#   HeapSetInformation            XP heap LFH / terminate-on-corruption control
echo "== augmenting kernel32 =="
python3 "$TOOLS/extend_pe_exports.py" "$IN_K32" "$OUT_K32" \
    GetModuleHandleExW=ExKernel.GetModuleHandleExW \
    GetModuleHandleExA=ExKernel.GetModuleHandleExA \
    IsWow64Process=ExKernel.IsWow64Process \
    InitializeSListHead=ExKernel.InitializeSListHead \
    InterlockedPushEntrySList=ExKernel.InterlockedPushEntrySList \
    InterlockedPopEntrySList=ExKernel.InterlockedPopEntrySList \
    InterlockedFlushSList=ExKernel.InterlockedFlushSList \
    QueryDepthSList=ExKernel.QueryDepthSList \
    HeapSetInformation=ExKernel.HeapSetInformation \
    RtlCaptureStackBackTrace=ExNtdll.RtlCaptureStackBackTrace \
    EncodePointer=ExKernel.EncodePointer \
    DecodePointer=ExKernel.DecodePointer \
    GetUserGeoID=ExKernel.GetUserGeoID \
    NNNVersionExW=ExKernel.GetVersionExW \
    NNNVersionExA=ExKernel.GetVersionExA \
    NNNVersion=ExKernel.GetVersion \
    NNNifyVersionInfoW=ExKernel.VerifyVersionInfoW

# user32 forwarders: XP-only user32 APIs.
#   IsWinEventHookInstalled       WinEvent "is anyone listening" hint -> ExUser
echo "== augmenting user32 =="
python3 "$TOOLS/extend_pe_exports.py" "$IN_U32" "$OUT_U32" \
    IsWinEventHookInstalled=ExUser.IsWinEventHookInstalled

# advapi32: redirect LsaLookupNames to ExAdvapi so the stock Service Control
# Manager resolves LocalService / NetworkService. This uses redirect + an
# ordinal-only alias (name table unchanged -> import hints preserved) and the
# timestamp bump (invalidates services.exe's stale advapi32 binding so it
# re-snaps and actually follows the forwarder); see tools/augment_advapi32.py.
echo "== augmenting advapi32 =="
python3 "$TOOLS/augment_advapi32.py" "$IN_ADV" "$OUT_ADV"

# msvcrt forwarders: XP-era CRT entry points osppsvc.exe and the OSPP licensing
# engine import by name from the system msvcrt.dll but Windows 2000's msvcrt
# does not export. ExMsvcrt implements each genuinely.
#   _wtof        wide-string to double
#   _wcstoi64 / _wcstoui64   wide-string to signed / unsigned 64-bit integer
echo "== augmenting msvcrt =="
python3 "$TOOLS/extend_pe_exports.py" "$IN_MSVCRT" "$OUT_MSVCRT" \
    _wtof=ExMsvcrt._wtof \
    _wcstoi64=ExMsvcrt._wcstoi64 \
    _wcstoui64=ExMsvcrt._wcstoui64

# rpcrt4: two kinds of change (see tools/augment_rpcrt4.py for full detail).
#   (1) Forwarders for XP-era RPC entry points osppsvc.exe / osppc.dll / osppobjs
#       import by name but W2K does not export: I_RpcExceptionFilter (faithfully),
#       I_RpcBindingInqLocalClientPID, and RpcServerInqCallAttributesW -- the last
#       genuinely implemented, as it is the call osppsvc's security callback uses
#       to judge the SPP client.
#   (2) Redirects of two entry points W2K exports but handles incompatibly with
#       Office 2010's SPP: RpcBindingSetAuthInfoExW (XP v2 RPC_SECURITY_QOS -> v1)
#       and RpcServerRegisterIfEx (lets osppsvc's local-only interface callback run
#       on W2K). Each keeps the genuine routine at an ordinal-only alias it calls
#       through. (The SPP port's reachability is fixed not here but in the
#       NetworkService token's default DACL -- see modules/exsvcauth/exsvcauth.c --
#       because W2K rejects an explicit descriptor on that endpoint.)
echo "== augmenting rpcrt4 =="
python3 "$TOOLS/augment_rpcrt4.py" "$IN_RPC" "$OUT_RPC"

# dnsapi forwarder: the XP unified DnsFree the OSPP licensing engine imports;
# ExDnsapi dispatches it to Windows 2000's own DnsRecordListFree / LocalFree.
echo "== augmenting dnsapi =="
python3 "$TOOLS/extend_pe_exports.py" "$IN_DNS" "$OUT_DNS" \
    DnsFree=ExDnsapi.DnsFree

# msv1_0 logon augmentation: redirect the two LSA entry points to ExW2kSvc so the
# stock Service Control Manager can start a service as LocalService /
# NetworkService (W2K's MSV1_0 has no passwordless logon for them); the originals
# are preserved as ordinal-only aliases so ExW2kSvc forwards every other logon.
echo "== augmenting msv1_0 =="
python3 "$TOOLS/augment_msv1_0.py" "$IN_MSV" "$OUT_MSV"

# Note: oleaut32 is also a KnownDLL that gains an additive forwarder, but for the
# Mypal 78 browser rather than Office (oleaut32 ordinal 327 == VarDateFromUdateEx,
# forwarded to ExOleaut). It is produced by the companion build/augment_oleaut32.sh
# and deployed into system32 the same way; see "Running Mypal 78" in README.md.
echo "== done: $OUT_K32 $OUT_U32 $OUT_ADV $OUT_MSVCRT $OUT_RPC $OUT_DNS $OUT_MSV =="
