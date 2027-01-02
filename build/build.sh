#!/bin/bash
#============================================================================
# build.sh -- cross-build the whole ExWrapper suite for Windows 2000 (i386).
#
# Produces, in this build/ directory:
#     ExCore.dll + excore.lib    the shared runtime and its import library
#     one <Module>.dll per entry in the MODULES list below
#     comptest.exe               the comparative test harness
#
# Toolchain: clang (i686-windows-msvc, freestanding, i586 ISA) + lld-link,
# no CRT. Each binary is pinned to OS version 5.00 and then passed through
# fix_w2k_bss.py so the Windows 2000 loader commits zero-initialised globals
# and the file carries no post-W2K header flags.
#
# Every module is a directory under ../modules/<dir> holding <dir>.c and
# <dir>.def. The MODULES list maps each to its published DLL name and its
# preferred image base, plus, optionally, the extra import libraries only that
# module links against (comma-separated). The list is also the build order: a
# module that imports from another (ExKernel from ExNtdll, ExUrlmon from
# ExShlwap) comes after it.
#
# WHERE THE MODULES LIVE IN A PROCESS
# Every module has a slot of its own in one block, 0x5C000000-0x5CFFFFFF:
# ExCore at 0x5C000000 and each module 256 KB (0x40000) after another -- the
# bases in the list (check_module_slots below fails the build when a module
# outgrows its slot or two overlap). Windows 2000 places none of its own DLLs there
# (its system32 leaves 0x50150000-0x5D300000 free), and the block lies in
# what Windows XP keeps for its system DLLs, which programs written for XP
# avoid. Programs place their own DLLs from 0x10000000 up -- the linker's
# default for a DLL -- and big ones across the low gigabyte: Supermium's
# chrome.dll at 0x1A000000-0x27DD3000 (221 MB), Chrome 49's chrome_child.dll
# and Steam's libcef.dll at 0x10000000, Office 2010's at 0x10000000-
# 0x4A000000. A module of ours inside such a DLL's range made Windows load
# that DLL elsewhere and apply its relocations, which turns every page with
# an address in it into a private copy in every process: Supermium's
# chrome.dll then took 220 MB of private memory in each of its processes, a
# 1 GB machine ran out of memory within a minute, and Supermium discarded its
# tabs and failed. ExCore at 0x10000000 alone moved the first 0x10000000 DLL
# of every program.
#============================================================================
set -e
cd "$(dirname "$0")"

INC=../include
TOOLS=../tools

# Freestanding, Pentium-baseline compile flags (see the note on -march=i586:
# it keeps codegen within the original Pentium instruction set so the binaries
# run on every Windows 2000-capable CPU).
# -fno-strict-aliasing: code for Windows looks at one piece of memory through
# several types -- a structure as an array of DWORDs, a system structure by its
# offsets -- and Microsoft's compiler, which it is written for, allows that. This
# one would otherwise take a field written in one way and read in the other for
# two fields, and leave the write out.
CFLAGS="--target=i686-windows-msvc -march=i586 -c -Os -ffreestanding \
        -fno-stack-protector -fno-builtin -fno-strict-aliasing -fms-extensions -Wall -I$INC"

# Optional diagnostic switches for a one-off test build, e.g.
#     EXWRAPPER_DIAGNOSTIC_DEFINES="-DEXADVAPI_CRYPTO_TRACE" ./build.sh
# compiles every module with that macro defined. Each module's trace macro
# has its own name (EXADVAPI_CRYPTO_TRACE, EXB_TRACE, EXRPC_SERVER_TRACE, ...),
# so naming one affects only that module. Never set for a release build.
CFLAGS="$CFLAGS ${EXWRAPPER_DIAGNOSTIC_DEFINES:-}"

# /Brepro makes every link reproducible: the PE TimeDateStamp becomes a hash of the
# output instead of the wall-clock build time, so rebuilding unchanged sources yields
# byte-identical binaries (no spurious diffs in git, and a rebuilt installer can be
# verified against a published one). The Windows 2000 loader never interprets the
# stamp of these modules (none of them is bound), so the value is purely cosmetic.
LDDLL="/machine:x86 /subsystem:windows,5.00 /osversion:5.00 /entry:DllEntry /nodefaultlib /Brepro"
LDEXE="/machine:x86 /subsystem:console,5.00 /osversion:5.00 /entry:start   /nodefaultlib /Brepro"

# dir : published DLL name : preferred image base [: extra import libraries]
MODULES="
exntdll:ExNtdll:0x5C0C0000
exkernel:ExKernel:0x5C040000:exntdll.lib,ntdll.lib
exadvapi:ExAdvapi:0x5C080000:ntdll.lib
exnls:ExNls:0x5C100000
exgdi:ExGdi:0x5C140000
exshell:ExShell:0x5C180000
exshlwap:ExShlwap:0x5C1C0000
exsetup:ExSetup:0x5C200000:setupapi.lib,wintrust.lib,crypt32.lib
exmsvcrt:ExMsvcrt:0x5C240000:msvcrt.lib
excomctl:ExComctl:0x5C280000:exntdll.lib
exwsock:ExWsock:0x5C2C0000:msvcrt.lib
exuser:ExUser:0x5C300000:ntdll.lib
exole:ExOle:0x5C340000
exsvcauth:ExW2kSvc:0x5C380000
exuxtheme:uxtheme:0x5C3C0000
exrpcrt4:ExRpcrt4:0x5C440000:ntdll.lib
exmsi:ExMsi:0x5C400000:exrpcrt4.lib,ntdll.lib
exdnsapi:ExDnsapi:0x5C480000
exbcrypt:Bcrypt:0x5C4C0000
exoleaut:ExOleaut:0x5C540000
exwmiutils:wmiutils:0x5C580000:oleaut32.lib
excrypt:ExCrypt:0x5C5C0000
exurlmon:ExUrlmon:0x5C600000:exshlwap.lib
exdbghelp:ExDbghelp:0x5C640000:version.lib
exspool:ExSpool:0x5C680000
exads:ExAds:0x5C700000:oleaut32.lib,msvcrt.lib,adsldpc.lib
exhid:ExHid:0x5C740000
exwbem:ExWbem:0x5C780000:oleaut32.lib
exwinlogon:ExWinlogon:0x5C7C0000:exntdll.lib
exconsrv:ExConsrv:0x5C800000:ntdll.lib,csrsrv.lib
extrust:ExTrust:0x5C840000:wintrust.lib,crypt32.lib
exwmicookr:wmicookr:0x5C880000:oleaut32.lib
exncobjapi:ncobjapi:0x5C8C0000:ntdll.lib
"

echo "== import libraries =="
# msvcrt: the C runtime's string routines a module uses as Windows XP's own
# code does (ExAds compares account names with _wcsicmp, as XP's activeds);
# adsldpc: ADSI's memory and directory helpers (ExAds, as XP's activeds);
# ntdll: the Windows XP functions the augmented ntdll exports, for the tests,
# and the native services some modules call themselves (include/exidentity.h;
# ExConsrv inside csrss); csrsrv: the CSR server's
# own services, for ExConsrv (a CSR server DLL's imports); setupapi and
# wintrust: Windows 2000's setupapi (its global flags and allocator) and the
# catalog database, for ExSetup's Windows XP setupapi functions and for ExTrust
# (Windows XP's catalog removal over Windows 2000's catalog store); hal and
# the xp* ones: the kernel driver and the test drivers, which import what
# Windows XP's kernel, HAL and driver libraries export.
for imp in kernel32 ole32 oleaut32 advapi32 ws2_32 user32 gdi32 version msvcrt adsldpc ntdll ntoskrnl csrsrv setupapi wintrust \
           hal xpktest_ntoskrnl xpktest_hal xpktest_ks xpktest2_ntoskrnl xpktest2_hal xpktest2_ndis xpktest2_scsiport \
           xpktest2_videoprt xpktest3_ntoskrnl xphidtest_hidclass xpdvtest_videoprt xpdvtest_win32k xpwlantest_ndis; do
    llvm-dlltool -m i386 -k -d $imp.def -l $imp.lib
done

echo "== ExCore.dll (shared runtime) =="
clang $CFLAGS ../core/excore.c    -o excore.obj
clang $CFLAGS ../core/exformat.c  -o exformat.obj
clang $CFLAGS ../core/exsession.c -o exsession.obj
clang $CFLAGS ../core/exaskservice.c -o exaskservice.obj
lld-link $LDDLL /base:0x5C000000 /dll excore.obj exformat.obj exsession.obj exaskservice.obj kernel32.lib \
         /def:../core/excore.def /implib:excore.lib /out:ExCore.dll

echo "== excrypto.lib (shared cryptographic primitives, static library) =="
# The SHA-1/SHA-2/MD5, AES, RSA (Montgomery + CRT) and PKCS#1 primitives that
# several modules need (see include/excrypto.h). Linked statically: every
# module below gets excrypto.lib on its link line, and the linker pulls in
# only the objects a module actually references, so modules that use no
# cryptography carry none of it and no module depends on another at run time.
# Verified on the host by test/host/excrypto_hosttest.py.
cryptoobjs=""
for src in ../core/crypto/*.c; do
    obj="excrypto-$(basename "$src" .c).obj"
    clang $CFLAGS -Wframe-larger-than=3500 "$src" -o "$obj"
    cryptoobjs="$cryptoobjs $obj"
done
llvm-lib /out:excrypto.lib $cryptoobjs

# The sources a module has from another part of the project, compiled for it once more.
shared_sources_of() {
    case "$1" in
    # how an entry of ExCompat's writes a Windows version
    exmsi) echo ../modules/excompat/exc_imageversion.c;;
    # a program's own WMI provider is put behind the same object as the host's (ExWmiPrv.exe)
    exwbem) echo ../core/exwmiclient.c ../modules/exwmiprv/exwmiprv_own.c ../modules/exwmiprv/exwmiprv_provider.c ../modules/exwmiprv/exwmiprv_answers.c \
                 ../modules/exwmiprv/exwmiprv_events.c ../modules/exwmiprv/exwmiprv_sinksecurity.c;;
    esac
}

PES="ExCore.dll"
for entry in $MODULES; do
    dir=$(echo "$entry"  | cut -d: -f1)
    name=$(echo "$entry" | cut -d: -f2)
    base=$(echo "$entry" | cut -d: -f3)
    extralibs=$(echo "$entry" | cut -s -d: -f4 | tr ',' ' ')
    echo "== $name.dll (from modules/$dir) =="
    # Compile every .c in the module directory (a large module may be split
    # across several source files, e.g. exntdll.c + exsxs.c) and link them all.
    objs=""
    for src in ../modules/$dir/*.c $(shared_sources_of $dir); do
        obj="$dir-$(basename "$src" .c).obj"
        clang $CFLAGS "$src" -o "$obj"
        objs="$objs $obj"
    done
    # Hand-written assembly (modules/<dir>/*.S, Intel syntax, through the C
    # preprocessor): routines that must be instruction for instruction what
    # Windows XP runs -- ExMsvcrt's SSE2 math routines. Assembled for the
    # target alone (no -march: the file names its instructions itself).
    for src in ../modules/$dir/*.S; do
        [ -e "$src" ] || continue
        obj="$dir-$(basename "$src" .S)-asm.obj"
        clang --target=i686-windows-msvc -c -x assembler-with-cpp -I$INC "$src" -o "$obj"
        objs="$objs $obj"
    done
    # A module's resources, when it has any: modules/<dir>/<dir>.rc (e.g. the
    # manifest ExUxTheme creates its activation context from), compiled to
    # <dir>.res and linked into the DLL. Files the .rc names are found next
    # to it.
    if [ -f "../modules/$dir/$dir.rc" ]; then
        llvm-rc /I "../modules/$dir" /FO "$dir.res" "../modules/$dir/$dir.rc"
        objs="$objs $dir.res"
    fi
    # The module's messages in all languages (event log texts), when it has any:
    # modules/<dir>/<dir>_messages.txt, a message table.
    if [ -f "../modules/$dir/${dir}_messages.txt" ]; then
        python3 ../tools/message_table.py "../modules/$dir/${dir}_messages.txt" "$dir-messages.res"
        objs="$objs $dir-messages.res"
    fi
    lld-link $LDDLL /base:$base /dll $objs excore.lib excrypto.lib \
             kernel32.lib ole32.lib advapi32.lib ws2_32.lib user32.lib gdi32.lib $extralibs \
             /def:../modules/$dir/$dir.def /implib:$dir.lib /out:$name.dll
    PES="$PES $name.dll"
done

echo "== ExWerFault.exe (Windows Vista's crash-time recovery and restart: the AeDebug crash handler) =="
# A GUI program (no console window) that Windows 2000's UnhandledExceptionFilter
# starts as the AeDebug debugger (the installer sets it, keeping what was there
# for the hand-over): it runs a crashed program's recovery callback in the
# program, hands the crash on to the previous debugger (Dr. Watson) or shows
# Windows 2000's own "Application Error" message, and restarts the program
# (modules/exwerfault/). It imports ExKernel's ExKernelWerpGetRecoveryRoutine
# (exkernel.lib, from the module build above) and the kernel32 functions
# ExWrapper adds (kernel32.lib); psapi, userenv, comctl32 and shell32 are loaded
# when needed. Installed with the tools (%ProgramFiles%\ExWrapper).
werfault_objects=""
for werfault_source in exwerfault exwerfault_recovery exwerfault_handover exwerfault_restart; do
    clang $CFLAGS -I../modules/exwerfault ../modules/exwerfault/$werfault_source.c -o $werfault_source.obj
    werfault_objects="$werfault_objects $werfault_source.obj"
done
llvm-rc /I ../modules/exwerfault /FO exwerfault.res ../modules/exwerfault/exwerfault.rc
lld-link $(echo "$LDEXE" | sed 's/subsystem:console/subsystem:windows/') $werfault_objects exwerfault.res \
         kernel32.lib user32.lib advapi32.lib version.lib exkernel.lib /out:ExWerFault.exe
PES="$PES ExWerFault.exe"

echo "== werrecoverytest.exe (on-target test of Windows Vista's application recovery and restart) =="
# WERTEST.EXE: kernel32's Vista names imported as a program built for Vista
# imports them (the augmented kernel32's forwarders to ExKernel), ExNtdll's
# system pointers through the augmented ntdll, ExKernel's interface to the crash
# handler: Vista's block behind the PEB, its results and limits, the machine's
# cookie, another process's registration, a recovery started remotely, and two
# real crashes handled by ExWerFault (Dr. Watson as before; Windows 2000's own
# "Application Error" message with no previous debugger), each restarted.
# "WERTEST:" lines, console and COM1.
clang $CFLAGS ../test/werrecoverytest.c -o werrecoverytest.obj
lld-link $LDEXE werrecoverytest.obj kernel32.lib user32.lib advapi32.lib ntdll.lib exkernel.lib \
         /out:werrecoverytest.exe
PES="$PES werrecoverytest.exe"

echo "== comptest.exe (comparative harness) =="
clang $CFLAGS ../test/comptest.c -o comptest.obj
lld-link $LDEXE comptest.obj kernel32.lib /out:comptest.exe
PES="$PES comptest.exe"

echo "== aesprovtest.exe (on-target known-answer test of the PROV_RSA_AES provider) =="
# Run on Windows 2000 after deploying ExAdvapi.dll: checks the provider against
# vectors generated with Python's cryptography (test/host/gen_aesprov_vectors.py)
# and reports PASS/FAIL lines to the console and COM1.
clang $CFLAGS -I../test ../test/aesprovtest.c -o aesprovtest.obj
lld-link $LDEXE aesprovtest.obj kernel32.lib /out:aesprovtest.exe
PES="$PES aesprovtest.exe"

echo "== officesmoke.exe (on-target start-up test of the installed Office 2010 applications) =="
# Starts each installed Office application the way Explorer does and reports
# STARTED / EXITED / NOT-STARTED / TIMEOUT, the windows it shows and any loader
# hard-error box; /load lists the modules a DLL load resolves to (Side-by-Side).
# Console and COM1, "OSMOKE:" lines. Run by diagnostics/OFFCHECK.src.bat.
clang $CFLAGS ../test/officesmoke.c -o officesmoke.obj
lld-link $LDEXE officesmoke.obj kernel32.lib user32.lib /out:officesmoke.exe
PES="$PES officesmoke.exe"

echo "== filecopytest.exe (on-target test of Windows XP's CopyFileEx flags through kernel32) =="
# Run on Windows 2000 after installing ExWrapper: kernel32's CopyFileExW/A must
# lead to ExKernel, keep the genuine routines at ordinals 1100/1101, and honour
# COPY_FILE_ALLOW_DECRYPTED_DESTINATION (Office 2010's document cache needs it).
# Console and COM1, "FILECOPY:" lines. Run by diagnostics/GOFFAES3.src.bat.
clang $CFLAGS ../test/filecopytest.c -o filecopytest.obj
lld-link $LDEXE filecopytest.obj kernel32.lib /out:filecopytest.exe
PES="$PES filecopytest.exe"

echo "== crypt32test.exe (on-target test of Windows XP's crypt32 behaviour through crypt32) =="
# Run on Windows 2000 after installing ExWrapper: checks that crypt32's
# redirected exports lead to ExCrypt, that the genuine Windows 2000 routines
# are kept at their aliases, and Windows XP's contracts (CryptProtectData with
# no description, round trips through CryptUnprotectData, the errors).
# Console and COM1, "CRYPT32:" lines. Run by diagnostics/GOFFAES3.src.bat.
clang $CFLAGS ../test/crypt32test.c -o crypt32test.obj
lld-link $LDEXE crypt32test.obj kernel32.lib /out:crypt32test.exe
PES="$PES crypt32test.exe"

echo "== faultreptest.exe (on-target test of what Windows XP's error reporting needs) =="
# Run on Windows 2000 after installing ExWrapper (with the xpsys payload): the
# ntdll functions faultrep.dll imports (LdrLockLoaderLock, LdrUnlockLoaderLock,
# _vsnwprintf, forwarded to ExNtdll) with XP's contracts, faultrep.dll loading
# from the system folder, and its event sources. Same verdicts on Windows XP.
# Console and COM1, "FAULTREP:" lines. Run by diagnostics/GOFFAES3.src.bat.
clang $CFLAGS ../test/faultreptest.c -o faultreptest.obj
lld-link $LDEXE faultreptest.obj kernel32.lib advapi32.lib /out:faultreptest.exe
PES="$PES faultreptest.exe"

echo "== sppdigitalpid.exe (on-target probe of Office's product ID through SPP) =="
# Makes the calls MSO.DLL makes for the product ID File > Help shows (SLOpen,
# SLGetSLIDList for the edition's product key, SLGetPKeyInformation
# "DigitalPID2", SLGetPolicyInformation "office-MPC") and reports each result.
# Console and COM1, "SPPPID:" lines. Run by hand (osppsvc started first).
clang $CFLAGS ../test/sppdigitalpid.c -o sppdigitalpid.obj
lld-link $LDEXE sppdigitalpid.obj kernel32.lib /out:sppdigitalpid.exe
PES="$PES sppdigitalpid.exe"

echo "== nlsinvarianttest.exe (on-target test of Windows XP's invariant locale) =="
# Run on Windows 2000 after installing ExWrapper: every locale function asked
# about LOCALE_INVARIANT (GetLocaleInfo, IsValidLocale, CompareString,
# LCMapString, GetStringType, the formatting functions, GetCalendarInfo and
# the enumerations, W and A) must answer exactly as Windows XP SP3 does
# (test/nlsinvariant_xp.h, recorded on XP with "nlsinvarianttest.exe dump").
# Console and COM1, "NLSINV:" lines. Run by diagnostics/GOFFAES3.src.bat.
clang $CFLAGS -I../test ../test/nlsinvarianttest.c -o nlsinvarianttest.obj
lld-link $LDEXE nlsinvarianttest.obj kernel32.lib /out:nlsinvarianttest.exe
PES="$PES nlsinvarianttest.exe"

echo "== iphlpapitest.exe (on-target test of Windows XP's GetBestInterfaceEx and ICMP echo functions through iphlpapi) =="
# Run on Windows 2000 after installing ExWrapper: iphlpapi's GetBestInterfaceEx
# leads to ExWsock and answers as Windows XP's: IPv4 (and IPv4-mapped IPv6)
# destinations exactly as GetBestInterface, IPv6 without an IPv6 stack
# ERROR_NOT_SUPPORTED, bad arguments ERROR_INVALID_PARAMETER; the ICMP echo
# functions Windows XP moved into iphlpapi ping 127.0.0.1 synchronously, with an
# event and with an APC routine, and their parsers, Icmp6CreateFile without
# IPv6 and the do_echo round trip answer as XP's. Same verdicts on Windows XP.
# Console and COM1, "IPHLP:" lines. Run by diagnostics/GOFFAES3.src.bat.
clang $CFLAGS ../test/iphlpapitest.c -o iphlpapitest.obj
lld-link $LDEXE iphlpapitest.obj kernel32.lib /out:iphlpapitest.exe
PES="$PES iphlpapitest.exe"

echo "== creduitest.exe (on-target test of Windows XP's credui.dll and the Credp helpers) =="
# Run on Windows 2000 after installing ExWrapper (with credui.dll from the XP
# payload): advapi32's CredpConvertCredential / CredpConvertTargetInfo /
# CredpEncodeCredential / CredpDecodeCredential lead to ExAdvapi and copy,
# convert, encrypt and decrypt exactly as Windows XP's advapi32 (block sizes,
# layouts, results for unreadable memory); credui.dll loads, parses user names
# and prompts for credentials (a helper thread types into its dialog). Same
# verdicts on Windows XP. Console and COM1, "CREDUI:" lines. Run by
# diagnostics/GOFFAES3.src.bat.
clang $CFLAGS ../test/creduitest.c -o creduitest.obj
lld-link $LDEXE creduitest.obj kernel32.lib user32.lib /out:creduitest.exe
PES="$PES creduitest.exe"

echo "== stgoptstest.exe (on-target test of Windows XP's STGOPTIONS version 2) =="
# Run on Windows 2000 after installing ExWrapper: ole32's StgCreateStorageEx /
# StgOpenStorageEx lead to ExOle and take Windows XP's version-2 STGOPTIONS
# block -- compound files created, written, reopened, the sector size reported
# back, Publisher's scratch-file call, XP's refusals and its order of checks,
# template files (missing, plain, EFS-encrypted). Same verdicts on Windows XP
# (one documented exception, see the program). Console and COM1, "STGOPT:"
# lines. Run by diagnostics/GOFFAES3.src.bat.
clang $CFLAGS ../test/stgoptstest.c -o stgoptstest.obj
lld-link $LDEXE stgoptstest.obj kernel32.lib /out:stgoptstest.exe
PES="$PES stgoptstest.exe"

echo "== xpnamestest.exe (on-target test of Windows XP's names for ordinal-only exports) =="
# Run on Windows 2000 after installing ExWrapper: the augmented comctl32 and
# shell32 export by name what Windows XP exports by name and Windows 2000 by
# ordinal only (SetWindowSubclass, the DPA/DSA arrays, the MRU lists,
# Str_SetPtrW, SHRestricted -- tools/augment_sysrepl_office.py ORDINAL_NAMES):
# each name at its ordinal's address, and the functions at work (a window
# subclassed and unsubclassed, arrays, an MRU list in the registry). Same
# verdicts on Windows XP. Console and COM1, "XPNAMES:" lines. Run by
# diagnostics/GOFFAES3.src.bat.
clang $CFLAGS ../test/xpnamestest.c -o xpnamestest.obj
lld-link $LDEXE xpnamestest.obj kernel32.lib /out:xpnamestest.exe
PES="$PES xpnamestest.exe"

echo "== xpexportstest.exe (on-target test of Windows XP's msvcrt, kernel32, ntdll and user32 functions for every program) =="
# Run on Windows 2000 after installing ExWrapper: imports by name the Windows
# XP functions the augmented msvcrt.dll, kernel32.dll, ntdll.dll and user32.dll
# export for every program (__iob_func and the C runtime's locale accessors,
# _strtoi64, _aligned_*, _scprintf & co., GetSystemTimes, GetProcessHandleCount,
# CheckRemoteDebuggerPresent, ntdll's bsearch and RtlGetNtVersionNumbers,
# DisableProcessWindowsGhosting) -- it does not start where one is missing -- and
# checks each against Windows XP's own answers. Same verdicts on Windows XP.
# Console and COM1, "XPEXP:" lines. Run by diagnostics/GOFFAES3.src.bat.
clang $CFLAGS ../test/xpexportstest.c -o xpexportstest.obj
lld-link $LDEXE xpexportstest.obj kernel32.lib msvcrt.lib ntdll.lib user32.lib version.lib /out:xpexportstest.exe
PES="$PES xpexportstest.exe"

echo "== xpkernel32test.exe (on-target test of Windows XP's kernel32 functions published from ExKernel, ntdll and lz32) =="
# XPK32T.EXE imports every function by name -- it does not start where one is
# missing -- and gives the same verdicts on Windows XP SP3 and on Windows 2000
# + ExWrapper: the 8.3 name check, DebugBreakProcess (a debugged and an
# undebugged child), the pointer encoding and last error through kernel32's
# and ntdll's names, the code page's file name, the registry quota, the
# firmware variables, the NUMA functions and classes 55 / 60, the geographical
# locations, the LZ functions over a compressed file (test/lz_cases.h, from
# test/host/gen_lz_cases.py).
clang $CFLAGS ../test/xpkernel32test.c -o xpkernel32test.obj
lld-link $LDEXE xpkernel32test.obj kernel32.lib ntdll.lib advapi32.lib /out:xpkernel32test.exe
PES="$PES xpkernel32test.exe"

echo "== xpexports2test.exe (on-target test of the advapi32, gdi32 and shell32 functions published in round 2) =="
# XPEXP2T.EXE imports the advapi32 and gdi32 functions by name -- it does not
# start where one is missing -- and looks shell32's up, with the same verdicts
# on Windows XP SP3 and on Windows 2000 + ExWrapper: the MD4 / MD5 / SHA-1
# primitives (every context byte, against Windows XP SP3's advapi32 run in the
# CPU emulator), RegSaveKeyExW / A in every format and refusal,
# IsTokenUntrusted, the CodeAuthz names of the Safer level functions,
# SHTestTokenMembership, GdiGetBitmapBitsSize (DEFERRED_LOWLEVEL.md E2).
clang $CFLAGS ../test/xpexports2test.c -o xpexports2test.obj
lld-link $LDEXE xpexports2test.obj kernel32.lib advapi32.lib gdi32.lib /out:xpexports2test.exe
PES="$PES xpexports2test.exe"

echo "== logontimeline.exe / logonrecorder.exe / procstartbench.exe (start-up, logon, and the cost of starting a program) =="
# LOGONTL.EXE, run from the Run key by harness/measure-logon.sh, reports when
# each process of the start-up and the logon was created and the processor
# time each used; PROCBNCH.EXE times starting a program that loads only
# kernel32 and one that loads user32 (and with it AppInit_DLLs), and names the
# modules the second carries -- the comparison of a machine with and without
# ExWrapper (HANDOFF/STATUS.md, "Start-up and logon timing").
# LOGONREC.EXE is for a machine that cannot be measured here: started by its
# user it installs itself as a service, records the next start -- processes,
# processor time, service states, what winlogon, userinit and Explorer wait
# for -- and hands over the report (test/logonrecorder.c).
clang $CFLAGS ../test/logontimeline.c -o logontimeline.obj
lld-link $LDEXE logontimeline.obj kernel32.lib ntdll.lib /out:logontimeline.exe
PES="$PES logontimeline.exe"
clang $CFLAGS ../test/logonrecorder.c -o logonrecorder.obj
lld-link $LDEXE logonrecorder.obj kernel32.lib user32.lib advapi32.lib ntdll.lib /out:logonrecorder.exe
PES="$PES logonrecorder.exe"
clang $CFLAGS ../test/procstartbench.c -o procstartbench.obj
lld-link $LDEXE procstartbench.obj kernel32.lib /out:procstartbench.exe
PES="$PES procstartbench.exe"

echo "== xpmsvcrt3test.exe / xpntdll3test.exe (on-target tests of the msvcrt and ntdll functions published in round 3) =="
# XPMSV3T.EXE imports msvcrt's thirteen by name: Windows XP's scanf engine
# (_snscanf / _snwscanf against Windows XP SP3's msvcrt run in the CPU
# emulator), the console functions on the program's own console, the __crt*
# NLS wrappers. XPNTD3T.EXE looks ntdll's up: the lock-free SList (every
# header byte, kernel32's and ntdll's names on one list, four threads) and the
# debug-print filter and DbgPrintEx (DEFERRED_LOWLEVEL.md E3).
clang $CFLAGS ../test/xpmsvcrt3test.c -o xpmsvcrt3test.obj
lld-link $LDEXE xpmsvcrt3test.obj kernel32.lib msvcrt.lib /out:xpmsvcrt3test.exe
PES="$PES xpmsvcrt3test.exe"
clang $CFLAGS ../test/xpntdll3test.c -o xpntdll3test.obj
lld-link $LDEXE xpntdll3test.obj kernel32.lib advapi32.lib /out:xpntdll3test.exe
PES="$PES xpntdll3test.exe"
# TRACEGT.EXE: Windows XP's EnumerateTraceGuids (ExAdvapi over Windows 2000's
# WMI service): the caller's array checks, two providers of its own registered,
# one enabled in a trace session of its own -- XP's records at every step.
clang $CFLAGS ../test/tracegtest.c -o tracegtest.obj
lld-link $LDEXE tracegtest.obj kernel32.lib advapi32.lib /out:tracegtest.exe
PES="$PES tracegtest.exe"
# XPSETUPT.EXE: setupapi's Windows XP names -- the renamed functions (second
# names of Windows 2000's own setupapi functions) and ExSetup's Windows XP
# code (catalogs, global flags, the policy channel, the administrator test).
clang $CFLAGS ../test/xpsetupapitest.c -o xpsetupapitest.obj
lld-link $LDEXE xpsetupapitest.obj kernel32.lib advapi32.lib /out:xpsetupapitest.exe
PES="$PES xpsetupapitest.exe"

echo "== d3d9test.exe (on-target test of Direct3D 9 / 8 and their kernel road: gdi32's DdEntry1..56) =="
# Run on Windows XP SP3 and on Windows 2000 + ExWrapper: d3d9.dll / d3d8.dll /
# d3d8thk.dll and gdi32's DdEntry functions against the machine's own view of
# its display (GDI's mode, the display device, ddraw's hardware caps).
clang $CFLAGS ../test/d3d9test.c -o d3d9test.obj
lld-link $LDEXE d3d9test.obj kernel32.lib user32.lib gdi32.lib /out:d3d9test.exe
PES="$PES d3d9test.exe"

echo "== connectextest.exe (on-target test of Windows XP's ConnectEx / DisconnectEx / SO_UPDATE_CONNECT_CONTEXT) =="
# Run on Windows 2000 + ExWrapper (ExWsock in the augmented msafd.dll) and on
# Windows XP SP3 (mswsock.dll's own): the same verdicts, over loopback --
# completion through events and completion ports, data after the connection,
# refused connections, the requests refused at once, I/O without the context
# update, SO_UPDATE_CONNECT_CONTEXT and DisconnectEx. "CONNECTEX:" lines,
# console and COM1.
clang $CFLAGS ../test/connectextest.c -o connectextest.obj
lld-link $LDEXE connectextest.obj kernel32.lib ws2_32.lib /out:connectextest.exe
PES="$PES connectextest.exe"

echo "== tcptabletest.exe (on-target test of Windows XP's TCP/UDP owner tables in iphlpapi) =="
# Run on Windows 2000 + ExWrapper (ExWsock behind the augmented iphlpapi.dll)
# and on Windows XP SP3 (iphlpapi's own): GetExtendedTcpTable /
# GetExtendedUdpTable in every class, the owning processes of this program's,
# a child process's and the System process's endpoints, the size estimates,
# sorting and refusals, GetOwnerModuleFrom*Entry, AllocateAndGet*ExTable-
# FromStack and the statistics functions with a family. "TCPTABLE:" lines,
# console and COM1.
clang $CFLAGS ../test/tcptabletest.c -o tcptabletest.obj
lld-link $LDEXE tcptabletest.obj kernel32.lib ws2_32.lib /out:tcptabletest.exe
PES="$PES tcptabletest.exe"

echo "== adaptersaddrtest.exe (on-target test of Windows XP's GetAdaptersAddresses in iphlpapi) =="
# Run on Windows 2000 + ExWrapper (ExWsock behind the augmented iphlpapi.dll)
# and on Windows XP SP3 (iphlpapi's own): derives from the machine's own data
# -- the adapter list, the address table, the interface rows, the IGMP
# groups, the TCP/IP and Network Connections registry keys -- what Windows
# XP's GetAdaptersAddresses returns there, and compares: the errors, the size
# contract, Windows XP's packing, every adapter (the loopback interface
# included), its addresses, groups, DNS data and friendly name, and the
# GAA_FLAG_* switches. "ADAPTADDR:" lines, console and COM1.
clang $CFLAGS ../test/adaptersaddrtest.c -o adaptersaddrtest.obj
lld-link $LDEXE adaptersaddrtest.obj kernel32.lib advapi32.lib ws2_32.lib msvcrt.lib /out:adaptersaddrtest.exe
PES="$PES adaptersaddrtest.exe"

echo "== addrinfotest.exe (on-target test of Windows XP's getaddrinfo / getnameinfo in ws2_32) =="
# Run on Windows 2000 + ExWrapper (ExWsock behind the augmented ws2_32.dll)
# and on Windows XP SP3 (ws2_32's own): Windows XP's argument checks and
# error codes, Winsock not started, numeric hosts in every form Windows XP's
# RtlIpv4StringToAddress reads, service names and numbers from the services
# database, the answers without a host, AI_CANONNAME, IPv6 literals, name
# lookups through the name space providers, getnameinfo's numeric, reverse
# and service answers and their errors, the wide functions. "ADDRINFO:"
# lines, console and COM1.
clang $CFLAGS ../test/addrinfotest.c -o addrinfotest.obj
lld-link $LDEXE addrinfotest.obj kernel32.lib ws2_32.lib /out:addrinfotest.exe
PES="$PES addrinfotest.exe"

echo "== xplookupstest.exe (on-target test of the Windows XP functions Steam looks up at run time) =="
# Run on Windows 2000 + ExWrapper (the augmented ntdll, kernel32, hid, psapi
# and iphlpapi) and on Windows XP SP3 (their own): every name exported,
# NtOpenProcessTokenEx / NtOpenThreadTokenEx with Windows XP's attribute
# rules, ntdll's IP text routines, the DEP policy functions judged against
# the machine's own policy, hid.dll's three report functions against the
# HID driver's answer, GetPerformanceInfo against the system information,
# CancelIPChangeNotify on a pending address-change request. "XPLOOKUP:"
# lines, console and COM1.
clang $CFLAGS ../test/xplookupstest.c -o xplookupstest.obj
lld-link $LDEXE xplookupstest.obj kernel32.lib advapi32.lib /out:xplookupstest.exe
PES="$PES xplookupstest.exe"

echo "== compositedtest.exe (on-target test of Windows XP's extended window style WS_EX_COMPOSITED) =="
# Run on Windows 2000 + ExWrapper (the augmented user32: CreateWindowEx,
# GetWindowLong, SetWindowLong, GetWindowInfo and SetParent -> ExUser) and on
# Windows XP SP3 (its own): the style accepted at creation and read back
# (already in WM_NCCREATE), nesting dropped, CS_CLASSDC / CS_PARENTDC
# refused, SetWindowLong's rules (descendants turned off, nesting refused),
# SetParent, another process reading it. "COMPOSITED:" lines, console and
# COM1.
clang $CFLAGS ../test/compositedtest.c -o compositedtest.obj
lld-link $LDEXE compositedtest.obj kernel32.lib user32.lib /out:compositedtest.exe
PES="$PES compositedtest.exe"

echo "== dropshadowtest.exe (on-target test of Windows XP's class style CS_DROPSHADOW and its drop shadow) =="
# Run on Windows 2000 + ExWrapper (the augmented user32: RegisterClass(Ex),
# UnregisterClass, GetClassInfo(Ex), GetClassLong and SetClassLong -> ExUser)
# and on Windows XP SP3 (its own): the class style registered, read back and
# changed; with the drop shadow turned on for the test (not saved), the
# "SysShadow" window under a pop-up -- its place, styles and pixels on the
# screen, following moves, sizes, the Z order, hiding and destruction, for
# right-to-left, small and regional windows -- and none for a child, a plain
# class or the setting off. "DROPSHADOW:" lines, console and COM1.
clang $CFLAGS ../test/dropshadowtest.c -o dropshadowtest.obj
lld-link $LDEXE dropshadowtest.obj kernel32.lib user32.lib gdi32.lib /out:dropshadowtest.exe
PES="$PES dropshadowtest.exe"

echo "== alphaicontest.exe (on-target test of Windows XP's 32-bpp alpha icons and cursors) =="
# Run on Windows 2000 + ExWrapper (the augmented user32: CreateIconIndirect ->
# ExUser) and on Windows XP SP3 (its own): a cursor and an icon from a 32-bpp
# colour bitmap with an alpha channel and an empty AND mask (Adobe Photoshop
# CS4's tool cursors) drawn over a background -- transparent pixels leave it,
# opaque ones show their colour; on Windows 2000 the mask the alpha channel
# implies (alpha below 0x80 transparent) -- and plain 32-bpp, 24-bpp and
# monochrome icons drawn through their own masks. "ALPHAICON:" lines,
# console and COM1.
clang $CFLAGS ../test/alphaicontest.c -o alphaicontest.obj
lld-link $LDEXE alphaicontest.obj kernel32.lib user32.lib gdi32.lib /out:alphaicontest.exe
PES="$PES alphaicontest.exe"

echo "== shellattrtest.exe (on-target test of Windows XP's SFGAO_STREAM: a folder is not a stream) =="
# Run on Windows 2000 + ExWrapper (the augmented shell32: SHGetDesktopFolder
# and SHBindToParent -> ExShell) and on Windows XP SP3 (its own): the Windows
# directory, the drive root, the system directory through its parent's own
# folder object and My Computer through the desktop answer SFGAO_FOLDER
# without SFGAO_STREAM, this program's own file SFGAO_STREAM without FOLDER
# (Adobe Bridge CS4 took Windows 2000's folders for files). "SHELLATTR:"
# lines, console and COM1.
clang $CFLAGS ../test/shellattrtest.c -o shellattrtest.obj
lld-link $LDEXE shellattrtest.obj kernel32.lib ole32.lib /out:shellattrtest.exe
PES="$PES shellattrtest.exe"

echo "== cc6test.exe + cc5test.exe (on-target test of Windows XP's Common Controls 6.0 through the manifest) =="
# CC6TEST.EXE carries the application manifest every program written for
# Windows XP's common controls carries (test/cc6test.rc, test/cc6test.manifest:
# a dependency on Microsoft.Windows.Common-Controls 6.0.0.0) and gets the
# store's Common Controls 6.0 through ExKernel's Side-by-Side; CC5TEST.EXE is
# the same program without the manifest and keeps the system's comctl32.dll.
# Both import comctl32's InitCommonControlsEx, from an import library made
# here (nothing else of comctl32 is imported).
printf 'LIBRARY comctl32.dll\nEXPORTS\nInitCommonControlsEx@4\n' > cc6test_comctl32.def
llvm-dlltool -m i386 -k -d cc6test_comctl32.def -l cc6test_comctl32.lib
llvm-rc /I ../test /FO cc6test.res ../test/cc6test.rc
clang $CFLAGS ../test/cc6test.c -o cc6test.obj
clang $CFLAGS -DCC6TEST_WITHOUT_MANIFEST ../test/cc6test.c -o cc5test.obj
lld-link $LDEXE cc6test.obj cc6test.res kernel32.lib user32.lib gdi32.lib cc6test_comctl32.lib /out:cc6test.exe
lld-link $LDEXE cc5test.obj kernel32.lib user32.lib gdi32.lib cc6test_comctl32.lib /out:cc5test.exe

echo "== vclstest.exe + vclsmix.exe (on-target test of Windows XP's versioned window classes) =="
# VCLSTEST.EXE carries the manifest naming Common Controls 6.0 as resource 1
# (its process default context); VCLSMIX.EXE the same manifest as resource
# 123, which no loader reads: it starts with Windows' own comctl32.dll and
# loads 6.0 under a context it builds from that resource -- Windows Explorer's
# situation with Internet Explorer 6's isolation-aware browseui.dll. Both run
# on Windows 2000 + ExWrapper (ExUser's exuser_versionedclass.c and
# exuser_dialogtemplate.c behind the augmented user32.dll) and on Windows XP
# SP3, which gives the same answers (test/versionedclasstest.c).
llvm-rc /I ../test /FO vclstest.res ../test/versionedclasstest.rc
llvm-rc /I ../test /FO vclsmix.res ../test/versionedclassmix.rc
clang $CFLAGS ../test/versionedclasstest.c -o vclstest.obj
clang $CFLAGS -DVERSIONEDCLASS_MIXED ../test/versionedclasstest.c -o vclsmix.obj
lld-link $LDEXE vclstest.obj vclstest.res kernel32.lib user32.lib cc6test_comctl32.lib /out:vclstest.exe
lld-link $LDEXE vclsmix.obj vclsmix.res kernel32.lib user32.lib cc6test_comctl32.lib /out:vclsmix.exe
# VCLSDLL.DLL, beside VCLSMIX.EXE: a DLL whose manifest is resource 2, as
# Office 2010's DLLs carry theirs -- the module context Windows XP's loader
# keeps for it, read with QueryActCtxW's IS_HMODULE / IS_ADDRESS forms.
llvm-rc /I ../test /FO vclsdll.res ../test/versionedclassdll.rc
clang $CFLAGS ../test/versionedclassdll.c -o vclsdll.obj
lld-link $LDDLL /base:0x3F000000 /dll /noimplib vclsdll.obj vclsdll.res kernel32.lib /out:vclsdll.dll
# VCLSLAZY.EXE (VCLSMIX's manifest, resource 123): a 6.0 class used under the
# context before 6.0 is loaded -- EXCEL.EXE's situation at an automation start.
clang $CFLAGS -DVERSIONEDCLASS_MIXED -DVERSIONEDCLASS_LAZY ../test/versionedclasstest.c -o vclslazy.obj
lld-link $LDEXE vclslazy.obj vclsmix.res kernel32.lib user32.lib cc6test_comctl32.lib /out:vclslazy.exe
PES="$PES cc6test.exe cc5test.exe"

echo "== processendtest.exe + .dll (on-target test: a process ends although one of its threads held a lock) =="
# PENDTEST.EXE starts itself; the copy ends while a thread of it holds the spin
# lock its DLL takes in DLL_PROCESS_DETACH (include/excore.h's ExSpinLockAcquire,
# ExCoreIsOnlyThread; test/processendtest.c). Both import ExCore.
clang $CFLAGS ../test/processendtest.c -o processendtest.obj
clang $CFLAGS -DPROCESSEND_DLL ../test/processendtest.c -o processendtest_dll.obj
printf 'LIBRARY PENDTEST.DLL\nEXPORTS\nPendTake\nPendRelease\nPendMake\n' > processendtest_dll.def
lld-link $LDEXE processendtest.obj excore.lib kernel32.lib /out:processendtest.exe
lld-link $LDDLL /base:0x3F100000 /dll /noimplib processendtest_dll.obj excore.lib kernel32.lib /def:processendtest_dll.def /out:processendtest.dll
PES="$PES processendtest.exe processendtest.dll"

echo "== infregistertest.exe + .dll (on-target test of the modules an INF section registers, as Windows XP does it) =="
# INFREGT.EXE writes an INF, puts copies of INFREGT.DLL beside it and has
# setupapi register and unregister them, with a callback and without
# (modules/exsetup/exsetup_registration.c; test/infregistertest.c).
clang $CFLAGS ../test/infregistertest.c -o infregistertest.obj
clang $CFLAGS -DINFREGISTER_DLL ../test/infregistertest.c -o infregistertest_dll.obj
printf 'LIBRARY INFREGT.DLL\nEXPORTS\nDllRegisterServer=RegisterServer\nDllUnregisterServer=UnregisterServer\nDllInstall=Install\n' > infregistertest_dll.def
lld-link $LDEXE infregistertest.obj kernel32.lib /out:infregistertest.exe
lld-link $LDDLL /base:0x3F200000 /dll /noimplib infregistertest_dll.obj kernel32.lib /def:infregistertest_dll.def /out:infregistertest.dll
PES="$PES infregistertest.exe infregistertest.dll"

echo "== driverpolicytest.exe (on-target test of packages signed for the Windows a setup program was given) =="
# DRVPOLCY.EXE makes a catalog for Windows XP with the installer's own code and
# asks the policy for drivers about it (modules/extrust/extrust_driverpolicy.c,
# extrust_catalogversion.c; test/driverpolicytest.c).
clang $CFLAGS -I../modules/exsetupgui ../test/driverpolicytest.c -o driverpolicytest.obj
clang $CFLAGS -DEXCAT_WINDOWS_VERSION='"2:5.1"' ../modules/exsetupgui/excatalog.c -o driverpolicytest_catalog.obj
clang $CFLAGS ../modules/exsetupgui/exlocaltrust.c -o driverpolicytest_trust.obj
lld-link $LDEXE driverpolicytest.obj driverpolicytest_catalog.obj driverpolicytest_trust.obj excrypto.lib excore.lib kernel32.lib advapi32.lib /out:driverpolicytest.exe
PES="$PES driverpolicytest.exe"

echo "== shellitemstest.exe (on-target test of shell32's functions 747, 748 and 750) =="
# SHITEMST.EXE: the attributes of the items in a data object, and edit controls
# that take only what may be in a name (modules/exshell/exshell_dataobject.c,
# exshell_limitinput.c; test/shellitemstest.c).
clang $CFLAGS ../test/shellitemstest.c -o shellitemstest.obj
lld-link $LDEXE shellitemstest.obj kernel32.lib /out:shellitemstest.exe
PES="$PES shellitemstest.exe"

echo "== delegatefoldertest.exe + .dll (on-target test of shell extensions whose items stand in My Computer) =="
# DELGFLD.EXE names the two folders of DELGFLD.DLL below ...\NameSpace\DelegateFolders
# and asks My Computer, the desktop, My Network Places and the Control Panel about their
# items (modules/exshell/exshell_delegatefolders.c; test/delegatefoldertest.c).
clang $CFLAGS ../test/delegatefoldertest.c -o delegatefoldertest.obj
clang $CFLAGS -DDELEGATEFOLDER_DLL ../test/delegatefoldertest.c -o delegatefoldertest_dll.obj
printf 'LIBRARY DELGFLD.DLL\nEXPORTS\nDllGetClassObject=GetClassObject\nDllCanUnloadNow=CanUnloadNow\nGetReport\n' > delegatefoldertest_dll.def
lld-link $LDEXE delegatefoldertest.obj kernel32.lib advapi32.lib /out:delegatefoldertest.exe
lld-link $LDDLL /base:0x3F300000 /dll /noimplib delegatefoldertest_dll.obj kernel32.lib /def:delegatefoldertest_dll.def /out:delegatefoldertest.dll
PES="$PES delegatefoldertest.exe delegatefoldertest.dll"

echo "== imageliststest.exe (on-target test of image lists for both libraries of common controls) =="
# IMGLTEST starts with Windows' own comctl32.dll and loads Common Controls 6.0
# under the context of its resource 123: lists of the one in the functions and
# controls of the other (modules/excomctl/excomctl_imagelists.h;
# test/imageliststest.c).
llvm-rc /I ../test /FO imageliststest.res ../test/imageliststest.rc
clang $CFLAGS ../test/imageliststest.c -o imageliststest.obj
lld-link $LDEXE imageliststest.obj imageliststest.res kernel32.lib user32.lib gdi32.lib cc6test_comctl32.lib /out:imageliststest.exe
PES="$PES imageliststest.exe"

echo "== knowndlltest.exe (on-target test of Windows XP's rule that a process's activation contexts come before the Known DLLs) =="
# KDLLTEST plays the creating process with ExNtos.sys's device request itself
# and starts suspended copies of itself as the new processes; it imports
# kernel32 only, so that ExWrapper's own CreateProcess layer (loaded with
# user32) is not part of what it tests (test/knowndlltest.c).
clang $CFLAGS ../test/knowndlltest.c -o knowndlltest.obj
lld-link $LDEXE knowndlltest.obj kernel32.lib /out:knowndlltest.exe
PES="$PES knowndlltest.exe"

echo "== wmftest.exe (on-target test of the Windows Media Format runtime the installer sets up from the XP media) =="
# WMFTEST writes a two-second clip with the Format SDK's writer (Windows Media
# Video 8 + Windows Media Audio 8, so the encoder DMOs are found through their
# registration) and reads it back with its synchronous reader (the decoder
# DMOs), checking the pictures' colours and the sound; it loads wmvcore.dll at
# run time, so it reports a missing runtime instead of failing to start
# (test/wmftest.c).
clang $CFLAGS ../test/wmftest.c -o wmftest.obj
lld-link $LDEXE wmftest.obj kernel32.lib ole32.lib /out:wmftest.exe
PES="$PES wmftest.exe"

echo "== inktest.exe (on-target test of InkBall and the Tablet PC ink platform the installer sets up from the Tablet PC media) =="
# INKTEST checks system32\inkball.exe (InkBall 1.7.x) and the shortcut the
# install record names, then uses the ink objects the way InkBall does: an
# InkCollector (InkObj.dll) on a window of its own, enabled -- which starts
# the pen input server wisptis.exe through TpcPs.dll's proxies -- and a
# stroke drawn with the mouse through SendInput must come back as ink
# (Ink.Strokes.Count >= 1). The objects are reached by member name through
# IDispatch, so a missing platform is reported, not a failure to start
# (test/inktest.c).
clang $CFLAGS ../test/inktest.c -o inktest.obj
lld-link $LDEXE inktest.obj kernel32.lib user32.lib advapi32.lib ole32.lib oleaut32.lib version.lib /out:inktest.exe
PES="$PES inktest.exe"

echo "== xpprogramstest.exe (on-target test of MSConfig and Windows XP's games the installer sets up from the Windows XP SP3 media) =="
# XPPROGT checks that every file is where Windows XP's setup puts it, that
# Start -> Run finds MSConfig and the Internet games by their names, that the
# seven shortcuts lead to the games and that the Internet games' client is
# registered; then it starts each program: MSConfig must show its seven pages
# and their lists, Hearts and Spider Solitaire must deal their cards, each
# Internet game must open its start window -- and all must end when closed.
# "XPPROGRAMS:" lines, console and COM1 (test/xpprogramstest.c).
clang $CFLAGS ../test/xpprogramstest.c -o xpprogramstest.obj
lld-link $LDEXE xpprogramstest.obj kernel32.lib user32.lib gdi32.lib advapi32.lib ole32.lib /out:xpprogramstest.exe
PES="$PES xpprogramstest.exe"

echo "== manyappstest.exe (on-target stress test: every program of the Start menu at the same time) =="
# MANYAPPS starts every shortcut of the Start menu at once, whatever is
# installed, watches that all windows answer, closes some, starts others and
# the same ones again, round after round, and closes them all: no program may
# fail, hang or have to be ended, and the kernel's memory and the handles must
# come back. "MANYAPPS:" lines, console and COM1 (test/manyappstest.c).
clang $CFLAGS ../test/manyappstest.c -o manyappstest.obj
lld-link $LDEXE manyappstest.obj kernel32.lib user32.lib ole32.lib /out:manyappstest.exe
PES="$PES manyappstest.exe"

echo "== suspendprocesstest.exe (on-target test of Windows XP's NtSuspendProcess / NtResumeProcess) =="
# Run on Windows 2000 + ExWrapper (the augmented ntdll forwards them to
# ExNtdll) and on Windows XP SP3 (its kernel's services): found in ntdll;
# a child process stopped and started again, suspend counts, the Zw names,
# the handle's access, a handle of another type or none, an ended process.
# "SUSPENDPROCESS:" lines, console and COM1.
clang $CFLAGS ../test/suspendprocesstest.c -o suspendprocesstest.obj
lld-link $LDEXE suspendprocesstest.obj kernel32.lib /out:suspendprocesstest.exe
PES="$PES suspendprocesstest.exe"

echo "== wmiflagstest.exe (on-target test of WMI's locator and Windows XP's connection flags) =="
# Run on Windows 2000 + ExWrapper (ExWbem, CLSID_WbemLocator's server, around
# Windows 2000's wbemprox.dll) and on Windows XP SP3 (its own wbemprox.dll):
# ROOT\CIMV2 with and without WBEM_FLAG_CONNECT_USE_MAX_WAIT, Steam's own BIOS
# read, the argument checks, the other flags against the system's own
# wbemprox.dll, the class factory and the interfaces. With /timeout (lab
# only) the bounded wait with the WMI service's process suspended.
# "WMIFLAG:" lines, console and COM1.
clang $CFLAGS ../test/wmiflagstest.c -o wmiflagstest.obj
lld-link $LDEXE wmiflagstest.obj kernel32.lib ole32.lib oleaut32.lib advapi32.lib /out:wmiflagstest.exe
PES="$PES wmiflagstest.exe"

echo "== jobclosetest.exe (on-target test of Windows XP's JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) =="
# Run on Windows 2000 + ExWrapper (ExKernel's SetInformationJobObject /
# QueryInformationJobObject and the ExSvcHost service) and on Windows XP SP3
# (its own kernel): the flag set, reported and cleared as XP does, XP's
# refusals (basic class, unknown flag, wrong object, missing access), and the
# job's processes ended with exit code 0 when its last handle is closed --
# also when the process holding it is ended. Starts copies of itself.
# "JOBCLOSE:" lines, console and COM1.
clang $CFLAGS ../test/jobclosetest.c -o jobclosetest.obj
lld-link $LDEXE jobclosetest.obj kernel32.lib /out:jobclosetest.exe
PES="$PES jobclosetest.exe"

echo "== certsha2test.exe (on-target test of Windows XP SP3's SHA-2 certificate signatures in crypt32) =="
# Run on Windows 2000 + ExWrapper and on Windows XP SP3: crypt32's OID table
# knows sha256RSA/sha384RSA/sha512RSA and sha256/sha384/sha512 with XP's names
# and ALG_IDs; certificates signed with them verify (and a damaged signature
# or the wrong key is refused), hash, and build a chain the SSL policy
# accepts, SHA-1 being the control. Test certificates: test/certsha2_data.h
# (test/host/make_sha2_test_certs.py). "CERTSHA2:" lines, console and COM1.
clang $CFLAGS ../test/certsha2test.c -o certsha2test.obj
lld-link $LDEXE certsha2test.obj kernel32.lib /out:certsha2test.exe
PES="$PES certsha2test.exe"

echo "== nlatest.exe (on-target test of Windows XP's Network Location Awareness name space) =="
# Run on Windows 2000 + ExWrapper (ExWsock's NS_NLA provider, WSANSPIoctl
# behind the augmented ws2_32.dll, the service in ExSvcHost) and on Windows XP
# SP3, with and without a network card: Begin/Next/End/WSANSPIoctl/
# WSASetService answer XP's errors; the networks are listed as XP's service
# names them (DNS suffix or subnet) with XP's sizes and blobs; Chromium's
# "is there a network" question; notifications by event, APC, completion port
# and window message, cancelled by End; friendly names for all users and for
# the user reported added/changed/deleted. "NLATEST:" lines, console and COM1.
clang $CFLAGS ../test/nlatest.c -o nlatest.obj
lld-link $LDEXE nlatest.obj kernel32.lib advapi32.lib user32.lib /out:nlatest.exe
PES="$PES nlatest.exe"

echo "== rawinputtest.exe (on-target test of Windows XP's raw input in user32) =="
# Run on Windows 2000 + ExWrapper (ExUser behind the augmented user32.dll) and
# on Windows XP SP3 (user32 + win32k's own): the device list, names and
# information, RegisterRawInputDevices' verdict on every flag combination,
# GetRegisteredRawInputDevices, keyboard and mouse input through SendInput
# read with GetRawInputData (also with the cursor clipped to 2x2) and
# GetRawInputBuffer, the life of an HRAWINPUT, RIDEV_NOLEGACY, DefRawInputProc.
# "RAWINPUT:" lines, console and COM1.
clang $CFLAGS ../test/rawinputtest.c -o rawinputtest.obj
lld-link $LDEXE rawinputtest.obj kernel32.lib user32.lib /out:rawinputtest.exe
PES="$PES rawinputtest.exe"

echo "== rawpointertest.exe (on-target test of the mice's own records for raw input, ExNtos.sys) =="
# Windows 2000 + ExWrapper only: the requests of include/expointer.h -- every
# mouse watched and named as the raw input API names it, wrong requests refused
# untouched, any reading position, many listeners, registrations and threads at
# once ("stress SECONDS": for longer). "RAWPTR:" lines, console and COM1.
clang $CFLAGS ../test/rawpointertest.c -o rawpointertest.obj
lld-link $LDEXE rawpointertest.obj kernel32.lib ntdll.lib /out:rawpointertest.exe
PES="$PES rawpointertest.exe"

echo "== idesearchtest.exe (on-target test of Windows XP's quick search for IDE drives, ExNtos.sys) =="
# Windows 2000 + ExWrapper and Windows XP SP3: every IDE channel searched again
# (CM_Reenumerate_DevNode) and timed -- without a slave three seconds once, one
# from then on, an administrator's own limit kept; the drives found before and
# after are the same. "IDESRCHT SECONDS": searches while two threads write and
# compare files. "IDESRCH:" lines, console and COM1.
clang $CFLAGS ../test/idesearchtest.c -o idesearchtest.obj
lld-link $LDEXE idesearchtest.obj kernel32.lib advapi32.lib setupapi.lib /out:idesearchtest.exe
PES="$PES idesearchtest.exe"

echo "== launchtrace.exe (LTRACE: records how a program starts, process by process, under a small debugger) =="
# A diagnostic, not a test: run as LTRACE [/log file] [/minutes n] <program>
# on Windows 2000 + ExWrapper and on Windows XP SP3 and compare the two logs
# (DLL loads, the loader breakpoint, exceptions with module+export names,
# failed delay-loads, debug output, exit codes). See test/launchtrace.c.
clang $CFLAGS ../test/launchtrace.c -o launchtrace.obj
lld-link $LDEXE launchtrace.obj kernel32.lib /out:launchtrace.exe
PES="$PES launchtrace.exe"

echo "== uxthemetest.exe + uxthemetest_theme.mss (on-target test of uxtheme.dll in the classic state) =="
# Run on Windows 2000 after installing ExWrapper: asks the installed
# uxtheme.dll (ExUxTheme) every question a program can ask it with no visual
# style -- XP's export table, OpenThemeData / #61, the window properties of
# SetWindowTheme and EnableThemeDialogTexture, DrawThemeParentBackground's
# messages, the handle functions' argument checks, the system values with no
# theme, the Classic* ordinals, EnableTheming's ThemeActive choice (put back
# afterwards) and GetThemeDocumentationProperty on UXTTHEME.MSS, a theme file
# made here from test/uxthemetest_theme.rc (a resource-only DLL: the packer
# version, a string table, a themes_ini text). Same verdicts on Windows XP SP3
# with its Themes service stopped. Console and COM1, "UXTHEME:" lines. Run by
# diagnostics/GOFFAES3.src.bat with UXTTHEME.MSS next to it.
clang $CFLAGS ../test/uxthemetest.c -o uxthemetest.obj
lld-link $LDEXE uxthemetest.obj kernel32.lib user32.lib gdi32.lib advapi32.lib /out:uxthemetest.exe
PES="$PES uxthemetest.exe"
llvm-rc /FO uxthemetest_theme.res ../test/uxthemetest_theme.rc
printf 'void UxtThemeFileHoldsResourcesOnly(void) {}\n' > uxthemetest_theme_code.c
clang $CFLAGS uxthemetest_theme_code.c -o uxthemetest_theme_code.obj
lld-link /machine:x86 /dll /noentry /noimplib /nodefaultlib /Brepro /subsystem:windows,5.00 /osversion:5.00 \
         uxthemetest_theme_code.obj uxthemetest_theme.res /out:uxthemetest_theme.mss
rm -f uxthemetest_theme_code.c uxthemetest_theme_code.obj

echo "== devmodetest.exe (on-target test of Windows XP's IsValidDevmodeW / IsValidDevmodeA) =="
# Run on Windows 2000 after installing ExWrapper: winspool.drv's
# IsValidDevmodeW / IsValidDevmodeA lead to ExSpool and check a printer
# DEVMODE as Windows XP's winspool.drv does -- complete and broken DEVMODEs,
# the NUL fix-up of the names, and read-only and unreadable pages (XP's
# exception handler answers STATUS_ACCESS_VIOLATION). Same verdicts on
# Windows XP. Console and COM1, "DEVMODE:" lines. Run by
# diagnostics/GOFFAES3.src.bat.
clang $CFLAGS ../test/devmodetest.c -o devmodetest.obj
lld-link $LDEXE devmodetest.obj kernel32.lib /out:devmodetest.exe
PES="$PES devmodetest.exe"

echo "== adssdtest.exe (on-target test of Windows XP's activeds #29 / #30) =="
# Run on Windows 2000 after installing ExWrapper: activeds.dll's
# BinarySDToSecurityDescriptor (#29) and SecurityDescriptorToBinarySD (#30)
# lead to ExAds and convert as Windows XP's activeds does -- ADSI objects made
# with the system's own classes into binary security descriptors (canonical
# order, object ACEs, defaulted flags, trustee names and SIDs, the refusals)
# and back. Each case's result is hashed and compared with what Windows XP
# SP3 gave (test/adssd_xp.h); every result also goes to the dump file named on
# the command line. Console and COM1, "ADSSD:" lines. Run by
# diagnostics/GOFFAES3.src.bat.
clang $CFLAGS -I../test ../test/adssdtest.c -o adssdtest.obj
lld-link $LDEXE adssdtest.obj kernel32.lib ole32.lib oleaut32.lib advapi32.lib user32.lib adsldpc.lib \
         /out:adssdtest.exe
PES="$PES adssdtest.exe"

echo "== versiontest.exe + verprb14/11/d3/xs/i6.dll (on-target test of ExVersion) =="
# Run on Windows 2000 after installing ExWrapper (ExVersion.dll is built by
# build-excompat.sh): kernel32's version functions answered by the module that
# asks -- the program itself, VERPRB11.DLL (product 11) and VERPRBD3.DLL get
# Windows 2000's own answers, VERPRB14.DLL (product 14, the Office 2010
# family's) loads past its Windows XP SP3 check and gets Windows XP SP3's --
# then MSO.DLL, GROOVEEX.DLL and Simple MAPI in a program that is not Office;
# VERPRBXS.DLL (product 6.0.5824.16384, the XPS Essentials Pack's) loads past
# the XPS Document Writer driver's VerifyVersionInfoW check for Windows XP SP2
# and gets Windows XP SP3's, VERPRBI6.DLL (6.0.2800.1106, Internet Explorer
# 6's) gets Windows 2000's own -- the policy names the pack by its build;
# with /given (after ExCompatCfg /set VERSIONT.EXE xpsp3) every module gets
# Windows XP SP3's but VERPRBD3.DLL, the Direct3D runtime to ExVersion, which
# gets the running system's own. The five probes are one source with five
# version resources; the measurement is compiled into each of the six
# binaries, since ExVersion decides by the module a call comes from. The
# verify unit is linked into the test as the oracle of Windows XP's verdicts
# for the running system's numbers. Same verdicts on Windows XP.
# Console and COM1, "VERSION:" lines. Run by diagnostics/GOFFAES3.src.bat.
clang $CFLAGS -I../test ../test/versionprobe_measure.c -o versionprobe_measure.obj
clang $CFLAGS -I../test -DVERSIONPROBE_REQUIRES_XP_SP3 ../test/versionprobe.c -o versionprobe14.obj
clang $CFLAGS -I../test ../test/versionprobe.c -o versionprobe11.obj
clang $CFLAGS -I../test -DVERSIONPROBE_REQUIRES_XP_SP2_VERIFIED ../test/versionprobe.c -o versionprobexs.obj
llvm-rc /D VERSIONPROBE_PRODUCT_MAJOR=14 /FO versionprobe14.res ../test/versionprobe.rc
llvm-rc /D VERSIONPROBE_PRODUCT_MAJOR=11 /FO versionprobe11.res ../test/versionprobe.rc
llvm-rc /D VERSIONPROBE_PRODUCT_MAJOR=5  /FO versionprobed3.res ../test/versionprobe.rc
llvm-rc /D VERSIONPROBE_PRODUCT_MAJOR=6 /D VERSIONPROBE_PRODUCT_MINOR=0 /D VERSIONPROBE_PRODUCT_BUILD=5824 \
        /D VERSIONPROBE_PRODUCT_REVISION=16384 /FO versionprobexs.res ../test/versionprobe.rc
llvm-rc /D VERSIONPROBE_PRODUCT_MAJOR=6 /D VERSIONPROBE_PRODUCT_MINOR=0 /D VERSIONPROBE_PRODUCT_BUILD=2800 \
        /D VERSIONPROBE_PRODUCT_REVISION=1106 /FO versionprobei6.res ../test/versionprobe.rc
lld-link $LDDLL /base:0x3A000000 /dll versionprobe14.obj versionprobe_measure.obj versionprobe14.res \
         kernel32.lib /def:../test/versionprobe.def /noimplib /out:verprb14.dll
lld-link $LDDLL /base:0x3B000000 /dll versionprobe11.obj versionprobe_measure.obj versionprobe11.res \
         kernel32.lib /def:../test/versionprobe.def /noimplib /out:verprb11.dll
# VERPRBD3.DLL: VERPRB11.DLL's code with the product version of XP's d3d9.dll.
# lld-link names a DLL's export directory after the file it writes (a .def
# LIBRARY line does not change that), so the probe is linked as d3d9.dll in a
# folder of its own and renamed at once: no file named d3d9.dll is left here.
rm -rf d3d9probe.tmp && mkdir d3d9probe.tmp
lld-link $LDDLL /base:0x3C000000 /dll versionprobe11.obj versionprobe_measure.obj versionprobed3.res \
         kernel32.lib /def:../test/versionprobe.def /noimplib /out:d3d9probe.tmp/d3d9.dll
mv -f d3d9probe.tmp/d3d9.dll verprbd3.dll && rm -rf d3d9probe.tmp
lld-link $LDDLL /base:0x3D000000 /dll versionprobexs.obj versionprobe_measure.obj versionprobexs.res \
         kernel32.lib /def:../test/versionprobe.def /noimplib /out:verprbxs.dll
lld-link $LDDLL /base:0x3E000000 /dll versionprobe11.obj versionprobe_measure.obj versionprobei6.res \
         kernel32.lib /def:../test/versionprobe.def /noimplib /out:verprbi6.dll
clang $CFLAGS -I../test ../test/versiontest.c -I../modules/exversion -o versiontest.obj
clang $CFLAGS -I../modules/exversion ../modules/exversion/exversion_verify.c -o versiontest_verify.obj
lld-link $LDEXE versiontest.obj versionprobe_measure.obj versiontest_verify.obj kernel32.lib advapi32.lib user32.lib \
         /out:versiontest.exe
PES="$PES verprb14.dll verprb11.dll verprbd3.dll verprbxs.dll verprbi6.dll versiontest.exe"

echo "== minidumptest.exe (on-target comparison test of Windows XP's minidump writer) =="
# Run on Windows 2000 after installing ExWrapper, with Windows XP SP3's own
# dbghelp.dll next to it as XPDBGHL.DLL (test lab only, never shipped): checks
# that dbghelp's MiniDumpWriteDump and MiniDumpReadDumpStream lead to
# ExDbghelp, then writes the same dumps of a parked child process (every dump
# type, exceptions, user streams, callbacks, failures) with XP's writer and
# through dbghelp and compares them byte for byte. Console and COM1, "MDUMP:"
# lines. Run by diagnostics/GOFFAES3.src.bat.
clang $CFLAGS -I../test ../test/minidumptest.c -o minidumptest.obj
lld-link $LDEXE minidumptest.obj kernel32.lib /out:minidumptest.exe
PES="$PES minidumptest.exe"

echo "== oleauti8test.exe (on-target comparison test of 64-bit integer OLE Automation) =="
# Run on Windows 2000 after installing ExWrapper, with Windows XP SP3's own
# oleaut32.dll next to it as XPOLEAUT.DLL (test lab only, never shipped): every
# case runs through XP's DLL and through the system's oleaut32 (-> ExOleaut) in
# the same process and the two results are compared; report OLEI8RPT.TXT next
# to the program, "OLEAUTI8:" summary lines on the console and COM1. Run by
# diagnostics/GOFFAES3.src.bat.
clang $CFLAGS ../test/oleauti8test.c -o oleauti8test.obj
lld-link $LDEXE oleauti8test.obj kernel32.lib /out:oleauti8test.exe
PES="$PES oleauti8test.exe"

echo "== wmiutilstest.exe (on-target comparison test of the WMI path and query parsers) =="
# Runs test/wmiutils_cases.txt against a wmiutils.dll given on the command line
# (Windows XP's or ours, loaded directly) and writes a report; the reports of
# the two must be identical (test/wmiutils_xp_reference.txt is XP's).
# Usage: wmiutilstest.exe <dll> <cases> <report> [section]
clang $CFLAGS ../test/wmiutilstest.c -o wmiutilstest.obj
lld-link $LDEXE wmiutilstest.obj kernel32.lib ole32.lib oleaut32.lib /out:wmiutilstest.exe
PES="$PES wmiutilstest.exe"

echo "== ExSvcHost.exe (LocalSystem bridge service for the service accounts) =="
# A standalone service EXE (not a shim DLL): the SCM starts it as LocalSystem and
# it launches the configured LocalService/NetworkService targets via ExAdvapi.
# (Windows XP's memory-resource condition events are ExNtos.sys's, as XP's
# kernel's: modules/exntos/exntos_memevents.c.)
# exsvchost_jobclose.c ends the processes of a job whose limits include XP's
# JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE when its last handle is closed;
# exsvchost_nla.c is Windows XP's Network Location Awareness service (the LPC
# ports \NLAPublicPort and \NLAPrivatePort, include/exnla.h);
# exsvchost_wmibridge.c answers ExNtos.sys's kernel-mode WMI consumer routines
# from Windows 2000's WMI service (include/exwmibridge.h);
# exsvchost_installer.c registers Windows Installer 4.5 and Windows XP's WMI
# classes in the first start after Setup, without holding the desktop up;
# exsvchost_wmihost.c has the event providers of a WMI provider host that was
# ended loaded again (include/exwmihostnote.h);
# exsvchost_systemdlls.c looks whether system32 still has the system DLLs Setup
# has augmented, and starts Setup when Windows has replaced one;
# exsvchost_tracefiles.c gives a trace session with several files the next one
# (include/extracefiles.h), with ExAdvapi's routine for the header of a full one;
# exsvchost_bootstatus.c keeps Windows XP's boot status file and owns the cache of
# the programs that need no compatibility layer;
# exsvchost_idletasks.c keeps Windows XP's idle tasks (include/exidletasks.h);
# exsvchost_pipe.c is how programs ask those parts that have a pipe.
clang $CFLAGS ../modules/exsvchost/exsvchost.c -o exsvchost.obj
clang $CFLAGS ../modules/exsvchost/exsvchost_jobclose.c -o exsvchost_jobclose.obj
clang $CFLAGS ../modules/exsvchost/exsvchost_nla.c -o exsvchost_nla.obj
clang $CFLAGS ../modules/exsvchost/exsvchost_wmibridge.c -o exsvchost_wmibridge.obj
clang $CFLAGS ../modules/exsvchost/exsvchost_installer.c -o exsvchost_installer.obj
clang $CFLAGS ../modules/exsvchost/exsvchost_systemdlls.c -o exsvchost_systemdlls.obj
clang $CFLAGS ../modules/exsvchost/exsvchost_wmihost.c -o exsvchost_wmihost.obj
clang $CFLAGS ../modules/exsvchost/exsvchost_tracefiles.c -o exsvchost_tracefiles.obj
clang $CFLAGS ../modules/exsvchost/exsvchost_bootstatus.c -o exsvchost_bootstatus.obj
clang $CFLAGS ../modules/exsvchost/exsvchost_idletasks.c -o exsvchost_idletasks.obj
clang $CFLAGS ../modules/exsvchost/exsvchost_pipe.c -o exsvchost_pipe.obj
clang $CFLAGS ../modules/exadvapi/exadvapi_tracefiles.c -o exsvchost_tracefileheader.obj
lld-link $LDEXE exsvchost.obj exsvchost_jobclose.obj exsvchost_nla.obj exsvchost_wmibridge.obj exsvchost_installer.obj exsvchost_systemdlls.obj exsvchost_wmihost.obj exsvchost_tracefiles.obj \
    exsvchost_tracefileheader.obj exsvchost_bootstatus.obj exsvchost_idletasks.obj exsvchost_pipe.obj \
    kernel32.lib advapi32.lib \
    /out:ExSvcHost.exe
PES="$PES ExSvcHost.exe"

echo "== ExWmiPrv.exe (the host of Windows XP's WMI providers) =="
# The process in which the providers of Windows XP's WMI classes run
# (modules/exwmiprv; the DLLs and their class files come from the user's Windows
# XP media, tools/xp_wmi_payload.py): COM starts it when Windows 2000's WMI
# service asks for one of them. It also puts their classes into WMI's database
# ("/register") and takes them out ("/unregister"). Installed in
# system32\wbem. A program without a window.
EXWMIPRV_OBJECTS=
for part in exwmiprv exwmiprv_desktop exwmiprv_provider exwmiprv_namespace exwmiprv_answers exwmiprv_events exwmiprv_sinksecurity exwmiprv_filterproxy \
            exwmiprv_objects exwmiprv_objectblock exwmiprv_received exwmiprv_imports exwmiprv_insidewmi exwmiprv_printers \
            exwmiprv_own exwmiprv_ownclasses exwmiprv_drivers exwmiprv_clients exwmiprv_requester exwmiprv_decoupled \
            exwmiprv_listeners exwmiprv_admission exwmiprv_pipes exwmiprv_eventdata exwmiprv_service exwmiprv_register \
            exwmiprv_revive exwmiprv_restart; do
    clang $CFLAGS -I../modules/exwmiprv ../modules/exwmiprv/$part.c -o $part.obj
    EXWMIPRV_OBJECTS="$EXWMIPRV_OBJECTS $part.obj"
done
# ... with the WMI client's routines and the events with Windows XP's two properties
for source in ../core/exwmiclient.c ../modules/exwbem/exwbem_wider.c ../modules/exwbem/exwbem_eventclasses.c; do
    object=exwmiprv-$(basename "$source" .c).obj
    clang $CFLAGS "$source" -o "$object"
    EXWMIPRV_OBJECTS="$EXWMIPRV_OBJECTS $object"
done
lld-link $(echo "$LDEXE" | sed 's/subsystem:console/subsystem:windows/') $EXWMIPRV_OBJECTS \
    kernel32.lib user32.lib advapi32.lib ole32.lib oleaut32.lib ntdll.lib excore.lib /out:ExWmiPrv.exe
PES="$PES ExWmiPrv.exe"

echo "== ExSvcAcctd.exe (service-account prep + ObjectName '.\\' watcher) =="
# A thin launcher that registers LocalService/NetworkService, grants the
# service-logon right, and watches the service database to rewrite account
# ObjectNames to the ".\" local form (all via ExAdvapi). Run it as Administrator
# during setup of software that installs a NetworkService/LocalService service.
clang $CFLAGS ../modules/exsvcacctd/exsvcacctd.c -o exsvcacctd.obj
lld-link $LDEXE exsvcacctd.obj kernel32.lib /out:ExSvcAcctd.exe
PES="$PES ExSvcAcctd.exe"

echo "== fastcalltest.exe (on-target test of Windows XP's fast system calls: SYSENTER, KiFastSystemCall, SharedUserData) =="
# FASTCALL.EXE: ntdll's KiFastSystemCall / KiFastSystemCallRet / KiIntSystemCall
# (Windows XP's bytes, the augmented ntdll's routine), SharedUserData's
# SystemCall / SystemCallReturn (set by ExNtos.sys), services entered with XP's
# stub through each entry, threads at once, a debugger stepping through
# SYSENTER (Windows XP's single-step case); the same answers on Windows XP SP3.
# "FASTCALL:" lines, console and COM1.
clang $CFLAGS ../test/fastcalltest.c -o fastcalltest.obj
lld-link $LDEXE fastcalltest.obj kernel32.lib /out:fastcalltest.exe
PES="$PES fastcalltest.exe"

echo "== vistasynctest.exe (on-target test of Windows Vista's SRW locks, condition variables and one-time initialization) =="
# VISTASYN.EXE: kernel32's Vista names imported as a program built for Vista
# imports them (through the augmented kernel32's forwarders to ntdll and on to
# ExNtdll; ExKernel's Sleep* / InitOnce*): the words Vista's code leaves, the
# results and last errors, every InitOnce state, and threads racing every
# primitive on all processors. "VISTASYN:" lines, console and COM1.
clang $CFLAGS ../test/vistasynctest.c -o vistasynctest.obj
lld-link $LDEXE vistasynctest.obj kernel32.lib /out:vistasynctest.exe
PES="$PES vistasynctest.exe"

echo "== vistanlstest.exe (on-target test of Windows Vista's locale names and named-locale functions) =="
# VISNLS.EXE: kernel32's Vista locale names imported as a program built for
# Vista imports them (through the augmented kernel32's forwarders to ExNls):
# every locale Windows 2000 supports by name and by LCID, the types Vista
# added, the default locale names, ResolveLocaleName, EnumSystemLocalesEx, the
# Ex formatting / comparison functions against their LCID forms, the calendar
# types, GetNLSVersion(Ex), FindNLSString(Ex), the linguistic comparison flags,
# CompareStringOrdinal (against Windows 2000's own RtlCompareUnicodeString,
# hence ntdll.lib) and the enumerations with an lParam. "VISTANLS:" lines,
# console and COM1.
clang $CFLAGS ../test/vistanlstest.c -o vistanlstest.obj
lld-link $LDEXE vistanlstest.obj kernel32.lib ntdll.lib /out:vistanlstest.exe
PES="$PES vistanlstest.exe"

echo "== pintest.exe (on-target test that ExCore, ExNtdll and ExKernel stay mapped for the life of a process) =="
# PINTEST.EXE: a user32 program (so the ExCompat resident loads ExKernel from
# user32's start-up, as in every Windows program): the three foundation
# modules' loader counts pinned, and a LoadLibrary / FreeLibrary pair that
# leaves them mapped and working. "PINTEST:" lines, console and COM1.
clang $CFLAGS ../test/pintest.c -o pintest.obj
lld-link $LDEXE pintest.obj kernel32.lib user32.lib /out:pintest.exe
PES="$PES pintest.exe"

echo "== procfeaturetest.exe (on-target test of the processor features programs are told: Windows XP's SSE2) =="
# PROCFEAT.EXE: IsProcessorFeaturePresent against Windows XP's rule worked out
# from CPUID (ExNtos.sys sets the SSE2 entry Windows 2000's kernel never sets),
# SSE2 instructions at work and the XMM registers kept across thread switches.
# "PROCFEAT:" lines, console and COM1.
clang $CFLAGS ../test/procfeaturetest.c -o procfeaturetest.obj
lld-link $LDEXE procfeaturetest.obj kernel32.lib /out:procfeaturetest.exe
PES="$PES procfeaturetest.exe"

echo "== waitalltest.exe (on-target test of a satisfied wait for all objects: Windows XP's answers) =="
# WAITALLT.EXE: WaitForMultipleObjects / MsgWaitForMultipleObjects /
# NtWaitForMultipleObjects waiting for ALL objects answer WAIT_OBJECT_0 /
# WAIT_ABANDONED_0 as Windows XP's kernel does (the augmented ntdll's
# NtWaitForMultipleObjects routine, tools/sysdll_routines.py), and every other
# answer as before. "WAITALL:" lines, console and COM1.
clang $CFLAGS ../test/waitalltest.c -o waitalltest.obj
lld-link $LDEXE waitalltest.obj kernel32.lib user32.lib /out:waitalltest.exe
PES="$PES waitalltest.exe"

echo "== extprocinfotest.exe (on-target test of Windows XP's process information answers, classes 57 and 5) =="
# EXTPROC.EXE: NtQuerySystemInformation through ntdll's own export (the
# augmented ntdll's routine -> ExNtos.sys): class 57's layout, each thread's
# kernel stack and Win32 start address, the page directory frames, the
# length and probe rules; class 5 given a buffer too small reporting the size
# it needs, and Crashpad's sizing loop. "EXTPROC:" lines, console and COM1.
clang $CFLAGS ../test/extprocinfotest.c -o extprocinfotest.obj
lld-link $LDEXE extprocinfotest.obj kernel32.lib /out:extprocinfotest.exe
PES="$PES extprocinfotest.exe"

echo "== exthandletest.exe (on-target test of Windows XP's SystemExtendedHandleInformation, class 64) =="
# HANDLEX.EXE: NtQuerySystemInformation class 64 through ntdll's own export
# (the augmented ntdll's routine -> ExNtos.sys): the answer's layout and
# length rules, this process's own handles (values, objects, access,
# attributes, type indexes) against class 16, the probe rules and Crashpad's
# loop. "HANDLEX:" lines, console and COM1.
clang $CFLAGS ../test/exthandletest.c -o exthandletest.obj
lld-link $LDEXE exthandletest.obj kernel32.lib /out:exthandletest.exe
PES="$PES exthandletest.exe"

echo "== procnametest.exe (on-target test of Windows XP's process image names, classes 5 and 57) =="
# PNAMES.EXE: the names class 5 gives (the augmented ntdll's routine ->
# ExNtos.sys) for copies of itself named past 15 characters, in Cyrillic,
# Chinese and Greek letters, with characters whose low byte is 0, and started
# under another case of the name; the name layout; class 57's names against
# class 5's; Toolhelp32's szExeFile. "PNAMES:" lines, console and COM1.
clang $CFLAGS ../test/procnametest.c -o procnametest.obj
lld-link $LDEXE procnametest.obj kernel32.lib /out:procnametest.exe
PES="$PES procnametest.exe"

echo "== procimagetest.exe (on-target test of Windows XP's process image file name, class 27 and psapi) =="
# PIMAGE.EXE: NtQueryInformationProcess class 27 (ProcessImageFileName: the
# augmented ntdll's routine -> ExNtos.sys) for this process and the shell's,
# its length, access and handle rules; psapi's GetProcessImageFileNameW / A
# against it (looked up at run time). "PIMAGE:" lines, console and COM1.
clang $CFLAGS ../test/procimagetest.c -o procimagetest.obj
lld-link $LDEXE procimagetest.obj kernel32.lib /out:procimagetest.exe
PES="$PES procimagetest.exe"

echo "== stacktracetest.exe (on-target test of Windows XP's stack traces, RtlCaptureStackBackTrace and RtlWalkFrameChain) =="
# STACKBT.EXE: kernel32's and ntdll's RtlCaptureStackBackTrace and ntdll's
# RtlWalkFrameChain as Windows XP's ntdll gives them (ExNtdll's
# exntdll_stacktrace.c through the augmented ntdll): a known chain of frames,
# a NULL BackTraceHash, the hash, FramesToSkip, the 64-frame limit, and the
# walk's stops at a broken frame chain, a return address on the stack and one
# outside every module. Each check runs in a child process, so a fault is a
# failure reported with its exit code. Its own functions keep frame pointers
# (-fno-omit-frame-pointer): the frame chain is what it tests. "STACKBT:"
# lines, console and COM1.
clang $CFLAGS -fno-omit-frame-pointer ../test/stacktracetest.c -o stacktracetest.obj
lld-link $LDEXE stacktracetest.obj kernel32.lib /out:stacktracetest.exe
PES="$PES stacktracetest.exe"

echo "== sidstringtest.exe (on-target test of Windows XP's SID strings, ConvertStringSidToSidW / A) =="
# SIDSTR.EXE: ConvertStringSidToSidW and ConvertStringSidToSidA as Windows XP
# answers them (ExAdvapi's exadvapi_sidstring.c through the augmented
# advapi32): the SDDL two-letter SID strings -- well-known, machine-relative
# (LA, LG), domain-relative -- in any case, the strings XP refuses, the
# numeric form with its quirks, the last-error and memory contract, the A
# form and four threads at once. "SIDSTR:" lines, console and COM1.
clang $CFLAGS ../test/sidstringtest.c -o sidstringtest.obj
lld-link $LDEXE sidstringtest.obj kernel32.lib advapi32.lib /out:sidstringtest.exe
PES="$PES sidstringtest.exe"

echo "== sddltexttest.exe (on-target test of Windows XP's text form of security descriptors) =="
# SDDLTXT.EXE: the four functions between a security descriptor and its text
# (ExAdvapi's exadvapi_sddl.c through the augmented advapi32) against Windows
# XP's answers for 134 texts, which the same program wrote on Windows XP
# (test/sddltexttest_answers.h): the accounts LS and NS, the flags AI and AR,
# object entries, rights as names and numbers, blanks, mistakes; parts, lists,
# arguments, the ANSI forms, four threads at once. "SDDLTXT:" lines, console
# and COM1.
clang $CFLAGS ../test/sddltexttest.c -o sddltexttest.obj
lld-link $LDEXE sddltexttest.obj kernel32.lib advapi32.lib /out:sddltexttest.exe
PES="$PES sddltexttest.exe"

echo "== usernametest.exe (on-target test of GetUserName for a thread that acts for a client) =="
# USERNAME.EXE: GetUserName, GetUserNameEx and SSPI asked by threads at each
# level a client can allow (anonymous, identification, impersonation), as the
# first question of a new process and later, through a pipe, in services of the
# three service accounts, by four threads at once. The same answers on Windows
# XP. "USERNAME:" lines, console and COM1. Run it as an administrator.
clang $CFLAGS ../test/usernametest.c -o usernametest.obj
lld-link $LDEXE usernametest.obj kernel32.lib advapi32.lib user32.lib /out:usernametest.exe
PES="$PES usernametest.exe"

echo "== modulereftest.exe (on-target test of references to DLLs, and of DLLs that come and go) =="
# MODREF.EXE: what GetModuleHandleEx answers and refuses; that every reference
# (its own, LdrAddRefDll's, LoadLibrary's) needs its FreeLibrary and no other,
# for the DLL and for what it imports; a DLL that is pinned; and threads that
# load and free DLLs ExWrapper looks into while others load other ones. The
# same answers on Windows XP. "MODREF:" lines, console and COM1.
clang $CFLAGS ../test/modulereftest.c -o modulereftest.obj
lld-link $LDEXE modulereftest.obj kernel32.lib advapi32.lib user32.lib /out:modulereftest.exe
PES="$PES modulereftest.exe"

echo "== hiveunloadtest.exe (on-target test of NtUnloadKeyEx: a registry hive that is still in use) =="
# HIVEUNL.EXE: what the kernel refuses; a hive nobody uses; one with open keys,
# which goes with its last key and sets the event, whoever had that key; one
# that is loaded again meanwhile; forty at once; then threads that do all of it
# at the same time. The same answers on Windows XP. "HIVEUNL:" lines, console
# and COM1. Run it as an administrator.
clang $CFLAGS ../test/hiveunloadtest.c -o hiveunloadtest.obj
lld-link $LDEXE hiveunloadtest.obj kernel32.lib advapi32.lib /out:hiveunloadtest.exe
PES="$PES hiveunloadtest.exe"

echo "== shortnametest.exe (on-target test of SetFileShortName: another 8.3 name for a file) =="
# SHORTNAM.EXE: the names it gives and refuses, whom it refuses, that no other
# file's names suffer, and threads that rename, look and create at once. The
# same answers on Windows XP. "SHORTNAM:" lines, console and COM1. Run it as an
# administrator; the folder for temporary files has to be on an NTFS volume.
clang $CFLAGS ../test/shortnametest.c -o shortnametest.obj
lld-link $LDEXE shortnametest.obj kernel32.lib /out:shortnametest.exe
PES="$PES shortnametest.exe"

echo "== xpbasefunctionstest.exe + .dll (on-target test of Windows XP's smaller ntdll and kernel32 functions) =="
# XPBASEFN.EXE: the boot status file, copies of strings, all statuses as Win32
# errors, what a DLL's entry point knows of the loader (CALLOUT.DLL), the
# environment as a whole, the application compatibility cache. The same answers
# on Windows XP, where it has the function. "XPBASEFN:" lines, console and COM1.
clang $CFLAGS ../test/xpbasefunctionstest.c -o xpbasefunctionstest.obj
clang $CFLAGS ../test/xpbasefunctionstest_dll.c -o xpbasefunctionstest_dll.obj
printf 'LIBRARY CALLOUT.DLL\nEXPORTS\nCalloutAnswers\n' > xpbasefunctionstest_dll.def
lld-link $LDEXE xpbasefunctionstest.obj kernel32.lib advapi32.lib /out:xpbasefunctionstest.exe
lld-link $LDDLL /base:0x5E100000 /dll /noimplib xpbasefunctionstest_dll.obj kernel32.lib /def:xpbasefunctionstest_dll.def /out:xpbasefunctionstest.dll
PES="$PES xpbasefunctionstest.exe xpbasefunctionstest.dll"

echo "== idletasktest.exe (on-target test of Windows XP's idle tasks) =="
# IDLETASK.EXE: RegisterIdleTask, UnregisterIdleTask and ProcessIdleTasks: a
# task's two events, the order of the tasks, a program that ends with one, 512
# of them, and threads and programs that come and go. With IDLE: the computer
# left alone for Windows XP's twelve minutes. The same answers on Windows XP.
# "IDLETASK:" lines, console and COM1. Run it as an administrator.
clang $CFLAGS ../test/idletasktest.c -o idletasktest.obj
lld-link $LDEXE idletasktest.obj kernel32.lib advapi32.lib user32.lib /out:idletasktest.exe
PES="$PES idletasktest.exe"

echo "== xpcredentialtest.exe (on-target test of Windows XP's stored credentials) =="
# XPCRED.EXE: what a credential's target may be called (some 670 answers, by a
# checksum Windows XP SP3 gives), how long each type stays, what CredWrite takes
# and keeps, credentials of the logon session, and many threads. The same
# answers on Windows XP. "XPCRED:" lines, console and COM1.
clang $CFLAGS ../test/xpcredentialtest.c -o xpcredentialtest.obj
lld-link $LDEXE xpcredentialtest.obj kernel32.lib /out:xpcredentialtest.exe
PES="$PES xpcredentialtest.exe"

echo "== saferpolicytest.exe (on-target test of Windows XP's software restriction policies) =="
# SAFERPOL.EXE: SaferIdentifyLevel with rules of every kind, which of several
# counts, what SaferGetLevelInformation says about it, the log and the event of
# a file that was refused, and threads that ask while the rules change. The same
# answers on Windows XP. "SAFERPOL:" lines, console and COM1. Run it as an
# administrator.
clang $CFLAGS ../test/saferpolicytest.c -o saferpolicytest.obj
lld-link $LDEXE saferpolicytest.obj kernel32.lib advapi32.lib /out:saferpolicytest.exe
PES="$PES saferpolicytest.exe"

echo "== dnsconfigtest.exe (on-target test of what dnsapi tells programs about the DNS client) =="
# DNSCONF.EXE: DnsQueryConfigAllocEx, DnsFreeConfigStructure, DnsQueryConfig and
# DnsFree against GetComputerNameEx, IP Helper and the registry, also with a
# domain name and a search list, and many threads. The same answers on Windows
# XP. "DNSCONF:" lines, console and COM1. Run it as an administrator.
clang $CFLAGS ../test/dnsconfigtest.c -o dnsconfigtest.obj
lld-link $LDEXE dnsconfigtest.obj kernel32.lib advapi32.lib /out:dnsconfigtest.exe
PES="$PES dnsconfigtest.exe"

echo "== autoplaytest.exe (on-target test of programs that refuse AutoPlay) =="
# AUTOPLAY.EXE: SHCreateQueryCancelAutoPlayMoniker, IQueryCancelAutoPlay between
# two programs with every proxy class there is, and Explorer, which asks the
# window in front and the running objects before a disc may start something.
# "AUTOPLAY:" lines, console and COM1. Run it in a logged-on session.
clang $CFLAGS ../test/autoplaytest.c -o autoplaytest.obj
lld-link $LDEXE autoplaytest.obj kernel32.lib ole32.lib user32.lib advapi32.lib /out:autoplaytest.exe
PES="$PES autoplaytest.exe"

echo "== consolenotificationtest.exe (on-target test of winsta's notifications of the console) =="
# CONSNOTE.EXE: WinStationRegisterConsoleNotification and its counterpart next to
# wtsapi32's, with the workstation locked and unlocked (the harness unlocks it),
# WinStationIsHelpAssistantSession, RemoteAssistancePrepareSystemRestore, and
# many threads. The same answers on Windows XP. "CONSNOTE:" lines, console and
# COM1. Run it as an administrator in a logged-on session.
clang $CFLAGS ../test/consolenotificationtest.c -o consolenotificationtest.obj
lld-link $LDEXE consolenotificationtest.obj kernel32.lib user32.lib advapi32.lib /out:consolenotificationtest.exe
PES="$PES consolenotificationtest.exe"

echo "== drivermodelstest.exe (on-target test of Windows XP's choice of an INF's models section) =="
# DRVMODEL.EXE: INF files written by the test, with the sections Windows XP
# knows ([Manufacturer] with decorated names for a processor, a version, a kind
# of system) -- which section the system's own setupapi.dll installs a driver
# from, and SetupDiGetActualSectionToInstallEx (modules/exsetup/
# exsetup_infmodels.c, exsetup_infview.c, exsetup_actualsection.c). The answers
# are Windows XP SP3's.
clang $CFLAGS ../test/drivermodelstest.c -o drivermodelstest.obj
lld-link $LDEXE drivermodelstest.obj kernel32.lib setupapi.lib /out:drivermodelstest.exe
PES="$PES drivermodelstest.exe"

echo "== imagebasetest.exe (on-target test: every loaded DLL at the address it is linked for, as on Windows XP) =="
# IMGBASE.EXE loads the system DLLs the installer augments (by name) and the
# ExWrapper modules some XP functions forward to, then compares each loaded
# module's address with its file's ImageBase: a relocated system DLL (an
# augmented image grown into a neighbour, Section 10d step 1b of the
# installer) or module (outside its slot of the 0x5C000000 block) fails.
clang $CFLAGS ../test/imagebasetest.c -o imagebasetest.obj
lld-link $LDEXE imagebasetest.obj kernel32.lib /out:imagebasetest.exe
PES="$PES imagebasetest.exe"

echo "== noimporttest.exe (on-target test: an image that imports nothing starts with kernel32 loaded, as on Windows XP) =="
# NOIMPORT.EXE is linked with NO import library: its image has no import
# directory, the case of a packer stub such as AnyDesk's. Windows XP's loader
# loads kernel32 for every GUI or console image; Windows 2000's did not, and
# such a process died at kernel32!BaseProcessStartThunk. The augmented
# ntdll's LdrInitializeThunk routine (tools/sysdll_routines.py) loads it.
clang $CFLAGS ../test/noimporttest.c -o noimporttest.obj
lld-link $LDEXE noimporttest.obj /out:noimporttest.exe
PES="$PES noimporttest.exe"

echo "== fibertest.exe (on-target test: Windows XP's fiber conversion and IsGUIThread) =="
# FIBERS.EXE checks ConvertFiberToThread (forwarded to ExKernel) with the TEB
# byte HasFiberData that ExKernel's ConvertThreadToFiber and DeleteFiber keep
# as Windows XP does (exkernel_fiber.c), and user32's IsGUIThread (ExUser):
# every check gives the same answer on Windows XP SP3. AnyDesk imports both.
clang $CFLAGS ../test/fibertest.c -o fibertest.obj
lld-link $LDEXE fibertest.obj kernel32.lib /out:fibertest.exe
PES="$PES fibertest.exe"

echo "== svcsessiontest.exe (on-target test: Windows XP's session-change notifications to a service and a window) =="
# SVCSESS.EXE creates a service of its own that accepts SERVICE_ACCEPT_SESSIONCHANGE
# (Windows 2000's service controller refuses the bit; ExAdvapi passes the
# status on without it, exadvapi_svcsession.c), registers a window with
# WTSRegisterSessionNotification (ExUser), locks the workstation and waits for
# WTS_SESSION_LOCK and, once unlocked, WTS_SESSION_UNLOCK at both -- recorded by
# ExWinlogon, ExWrapper's winlogon notification package. Windows XP gives the
# same answers natively.
clang $CFLAGS ../test/svcsessiontest.c -o svcsessiontest.obj
lld-link $LDEXE svcsessiontest.obj kernel32.lib user32.lib advapi32.lib /out:svcsessiontest.exe
PES="$PES svcsessiontest.exe"

echo "== servicejointest.exe (on-target test: the service controller serves programs while Windows starts) =="
# SVCJOIN.EXE /install creates services of its own; after a restart one of them
# keeps the automatic start from ending while another asks the service
# controller for services, states and announcements (ExAdvapi's part of
# services.exe, exadvapi_servicestart.c). SVCJOIN.EXE then prints the results
# and removes everything. Windows XP gives the same answers, but only once
# every automatic service has started.
clang $CFLAGS ../test/servicejointest.c -o servicejointest.obj
lld-link $LDEXE servicejointest.obj kernel32.lib advapi32.lib /out:servicejointest.exe
PES="$PES servicejointest.exe"

echo "== servicehosttest.exe + two service DLLs (on-target test: Windows XP's service host) =="
# SVCHTEST.EXE registers a group of services for Windows' own svchost.exe --
# SVCHTST1.DLL exports SvchostPushServiceGlobals and is a service made for
# Windows XP's host, SVCHTST2.DLL is the same source without that export -- and
# looks at how the host runs them: the table of the process, the callback for a
# service's end, the DLL that is unloaded, and the reason of a service that
# cannot run (ExAdvapi's part of svchost.exe, exadvapi_servicehost.c). Windows
# XP gives the same answers natively.
clang $CFLAGS ../test/servicehosttest_service.c -o servicehosttest_service.obj
lld-link $LDDLL /dll servicehosttest_service.obj kernel32.lib advapi32.lib /export:ServiceMain=_ServiceMain@8 \
         /export:ServiceMainByAnotherName=_ServiceMainByAnotherName@8 \
         /export:SvchostPushServiceGlobals=_SvchostPushServiceGlobals@4 /noimplib /out:servicehosttest_xp.dll
lld-link $LDDLL /dll servicehosttest_service.obj kernel32.lib advapi32.lib /export:ServiceMain=_ServiceMain@8 \
         /export:ServiceMainByAnotherName=_ServiceMainByAnotherName@8 /noimplib /out:servicehosttest_2000.dll
clang $CFLAGS ../test/servicehosttest.c -o servicehosttest.obj
lld-link $LDEXE servicehosttest.obj kernel32.lib advapi32.lib /out:servicehosttest.exe
PES="$PES servicehosttest_xp.dll servicehosttest_2000.dll servicehosttest.exe"

echo "== wtssessiontest.exe (on-target test: the local sessions through wtsapi32's WTSEnumerateSessions / WTSQuerySessionInformation) =="
# WTSSESS.EXE dumps every answer of WTSEnumerateSessionsW/A and
# WTSQuerySessionInformationW/A (classes 0..17, every session listed and
# WTS_CURRENT_SESSION) and checks the console session against what the
# program knows of itself (its token's user and domain, its session id) and
# against Windows XP's refusals. Windows 2000 Professional has no terminal
# server, so its winsta.dll refuses every WinStation call (ERROR_APP_WRONG_OS);
# Windows XP's answers are the reference.
clang $CFLAGS ../test/wtssessiontest.c -o wtssessiontest.obj
lld-link $LDEXE wtssessiontest.obj kernel32.lib advapi32.lib /out:wtssessiontest.exe
PES="$PES wtssessiontest.exe"

echo "== powerbuttontest.exe (on-target test: the power button asks the programs first, as on Windows XP) =="
# PWRBTN.EXE (a Windows program: a console one would be ended by its console's
# CTRL_SHUTDOWN_EVENT) waits with a window; the acceptance harness presses the
# ACPI power button and the window refuses WM_QUERYENDSESSION, so Windows must
# stay up (modules/exwinlogon/exwinlogon_power.c). Windows 2000 alone powered
# off at once.
clang $CFLAGS ../test/powerbuttontest.c -o powerbuttontest.obj
lld-link $(echo "$LDEXE" | sed 's/subsystem:console/subsystem:windows/') powerbuttontest.obj kernel32.lib user32.lib \
         /out:powerbuttontest.exe
PES="$PES powerbuttontest.exe"

echo "== attachconsoletest.exe (on-target test: Windows XP's AttachConsole) =="
# ATTACHC.EXE, run from a console, starts a copy of itself without a console
# (DETACHED_PROCESS, a new process group), which attaches to the parent's
# console with AttachConsole -- ExKernel naming the target, ExConsrv attaching
# it inside csrss (include/exconsole.h) -- writes there, takes a Ctrl+Break of
# its own group, frees the console and attaches again: every answer as on
# Windows XP SP3.
clang $CFLAGS ../test/attachconsoletest.c -o attachconsoletest.obj
lld-link $LDEXE attachconsoletest.obj kernel32.lib /out:attachconsoletest.exe
PES="$PES attachconsoletest.exe"

echo "== layerinh.exe + layercon.exe (on-target test: Windows XP's layer inheritance through __COMPAT_LAYER) =="
# LAYERINH.EXE, started by ExSpoof with Windows XP SP3, checks that the
# programs it starts inherit the WINXPSP3 layer by Windows XP's rules
# (include/exlayers.h, applied by ExCompat): children with its environment or
# with a block naming the layer (Unicode and ANSI) see Windows XP SP3, a block
# without it the real Windows, system programs neither -- the variable dropped
# there except by cmd.exe --, a layer saved for a program's long path passes
# on as well. LAYERCON.EXE is the same program without user32 (no AppInit DLL
# reaches it: ExCompat's CreateProcessW hook applies the rules from the
# parent). Windows XP SP3 gives the same answers (its WIN2000 layer).
clang $CFLAGS ../test/layerinheritancetest.c -o layerinh.obj
lld-link $LDEXE layerinh.obj kernel32.lib advapi32.lib user32.lib /out:layerinh.exe
clang $CFLAGS -DLAYERTEST_CONSOLE_ONLY ../test/layerinheritancetest.c -o layercon.obj
lld-link $LDEXE layercon.obj kernel32.lib /out:layercon.exe
PES="$PES layerinh.exe layercon.exe"

echo "== ExNtos.sys (ExWrapper's kernel-mode part: Windows XP's processor feature SSE2, fast system calls, process, handle and NUMA information, the shared pointer cookie, Windows XP's kernel exports for XP drivers) =="
# A system-start kernel driver (modules/exntos/): what Windows XP's kernel
# does for every program that no user-mode code can do in its place.
# Kernel code must leave the floating-point / MMX / SSE state alone, so no
# such instructions are generated (-mno-mmx -mno-sse); a caller's buffers are
# written under the kernel's structured exception handling (__try / __except,
# -fasync-exceptions: ntoskrnl's _except_handler3); the image carries a
# checksum (/release), which the loader fix-ups below keep right.
# Windows XP's IPv4 / IPv6 text routines come from ExNtdll's source
# (modules/exntdll/exntdll_iptext.c, EXNTOS_KERNEL_BUILD): one code for ntdll
# and the kernel, as on Windows XP.
EXNTOS_CFLAGS="--target=i686-windows-msvc -march=i586 -mno-mmx -mno-sse -c -Os -ffreestanding \
               -fno-stack-protector -fno-builtin -fno-strict-aliasing -fms-extensions -fasync-exceptions -Wall -I../modules/exntos -I../include"
EXNTOS_PARTS="exntos exntos_procinfo exntos_imagename exntos_handleinfo exntos_numa exntos_fastcall exntos_cookie \
              exntos_debugfilter exntos_exports exntos_exporttable exntos_pushlock exntos_queuedlock exntos_xpkernel exntos_wmi \
              exntos_memevents exntos_rundown exntos_psaccess exntos_xprtl exntos_obhandles exntos_services \
              exntos_xpmemory exntos_csq exntos_regcallback exntos_threadctx exntos_ks exntos_prefetch \
              exntos_peimage exntos_bootdrivers exntos_wmiprovider exntos_driverload exntos_drivercompat \
              exntos_queryservices exntos_dbgprint exntos_knowndlls exntos_partition exntos_xpio \
              exntos_startio exntos_bugcheckreason exntos_cachemdl exntos_xpservices exntos_ndis exntos_videoprt \
              exntos_helpers exntos_codecheck exntos_imports exntos_hidclass exntos_dualview exntos_displaychange \
              exntos_pointer exntos_idesearch exntos_trace exntos_eventlogger exntos_wmiquery exntos_deviceio \
              exntos_partitionex exntos_biosdisks exntos_ctlcodes exntos_diskcodes \
              exntos_classlibrary exntos_classcodes exntos_cdromcodes exntos_aacscodes exntos_mountcodes \
              exntos_atacodes exntos_usbcodes exntos_securitycodes exntos_ipcodes exntos_diskwmi exntos_ndiswmi \
              exntos_wmilib exntos_machinewmi exntos_keyboardwmi exntos_usbwmi exntos_brightness exntos_ldm exntos_dynamicdisks \
              exntos_xpversion exntos_seexports exntos_usbtransfer exntos_usbmsdescriptors exntos_devicerestart exntos_shortname \
              exntos_unloadkey"
for driver_source in $EXNTOS_PARTS; do
    clang $EXNTOS_CFLAGS ../modules/exntos/$driver_source.c -o $driver_source.obj
done
# The rtl routines Windows XP's ntdll and kernel both have are one code for
# both here too (modules/exntdll/, EXNTOS_KERNEL_BUILD): the IPv4 / IPv6 text
# routines, the AVL generic tables, RtlRandomEx and RtlHashUnicodeString, and
# the run-time library's _vsnwprintf with the shared formatting engine
# (core/exformat.c, without floating point in the kernel).
EXNTOS_SHARED="exntdll_iptext exntdll_avltable exntdll_rtlshared exntdll_crtprint"
for shared_source in $EXNTOS_SHARED; do
    clang $EXNTOS_CFLAGS -DEXNTOS_KERNEL_BUILD ../modules/exntdll/$shared_source.c -o exntos_$shared_source.obj
done
clang $EXNTOS_CFLAGS -DEXNTOS_KERNEL_BUILD -DEXFORMAT_NO_FLOATING_POINT ../core/exformat.c -o exntos_exformat.obj
# Windows XP's rules for a version question are one code for programs and drivers
# as well (exntos_xpversion.c): pure computation, no import.
clang $EXNTOS_CFLAGS ../modules/exversion/exversion_verify.c -o exntos_exversion_verify.obj
lld-link /driver /subsystem:native,5.00 /osversion:5.00 /entry:DriverEntry /nodefaultlib /release /Brepro \
         /base:0x10000 $(for part in $EXNTOS_PARTS; do printf '%s.obj ' $part; done) \
         $(for shared_source in $EXNTOS_SHARED; do printf 'exntos_%s.obj ' $shared_source; done) exntos_exformat.obj \
         exntos_exversion_verify.obj ntoskrnl.lib hal.lib /out:ExNtos.sys
PES="$PES ExNtos.sys"

# XPKTEST.SYS + XPKTEST.EXE (test/xpkexportstest_driver.c, test/xpkexportstest.c):
# the test of Windows XP's kernel exports. The driver imports Windows XP's
# names from ntoskrnl.exe, HAL.dll and ks.sys (build/xpktest_ntoskrnl.def,
# build/xpktest_hal.def, build/xpktest_ks.def), so on Windows 2000 it loads
# only once ExNtos.sys has published them; the program installs it, runs its
# checks, removes it.
clang $EXNTOS_CFLAGS -I../test ../test/xpkexportstest_driver.c -o xpkexportstest_driver.obj
lld-link /driver /subsystem:native,5.00 /osversion:5.00 /entry:DriverEntry /nodefaultlib /release /Brepro \
         /base:0x10000 xpkexportstest_driver.obj xpktest_ntoskrnl.lib xpktest_hal.lib xpktest_ks.lib \
         /out:xpkexportstest.sys
clang $CFLAGS ../test/xpkexportstest.c -o xpkexportstest.obj
lld-link $LDEXE xpkexportstest.obj kernel32.lib advapi32.lib user32.lib /out:xpkexportstest.exe
PES="$PES xpkexportstest.sys xpkexportstest.exe"

# XPKTST2.SYS (test/xpkexportstest2_driver.c): the second driver XPKTEST.EXE
# runs -- the Windows XP names BlackWingCat's extended kernel adds, which
# ExNtos.sys gives with Windows XP's code, imported by name from ntoskrnl.exe,
# HAL.dll, NDIS.SYS, SCSIPORT.SYS and VIDEOPRT.SYS (build/xpktest2_*.def) and
# linked as a driver built for Windows XP (subsystem 5.01), as the drivers
# that need those names are.
clang $EXNTOS_CFLAGS -I../test ../test/xpkexportstest2_driver.c -o xpkexportstest2_driver.obj
lld-link /driver /subsystem:native,5.01 /osversion:5.01 /entry:DriverEntry /nodefaultlib /release /Brepro \
         /base:0x10000 xpkexportstest2_driver.obj xpktest2_ntoskrnl.lib xpktest2_hal.lib xpktest2_ndis.lib \
         xpktest2_scsiport.lib xpktest2_videoprt.lib /out:xpkexportstest2.sys
PES="$PES xpkexportstest2.sys"

# XPKTST3.SYS (test/xpkexportstest3_driver.c): the third driver XPKTEST.EXE
# runs -- Windows XP's routines for partition tables and device stacks, bound by
# name from ntoskrnl.exe (build/xpktest3_ntoskrnl.def); it sends its own requests
# to the disk with ExNtos.sys's code for that (exntos_deviceio.c).
clang $EXNTOS_CFLAGS -I../test ../test/xpkexportstest3_driver.c -o xpkexportstest3_driver.obj
lld-link /driver /subsystem:native,5.01 /osversion:5.01 /entry:DriverEntry /nodefaultlib /release /Brepro \
         /base:0x10000 /opt:ref xpkexportstest3_driver.obj exntos_deviceio.obj xpktest3_ntoskrnl.lib \
         /out:xpkexportstest3.sys
PES="$PES xpkexportstest3.sys"

# XPBOOTP.SYS + XPBOOTT.EXE (test/xpbootdrivertest_driver.c, test/xpbootdrivertest.c):
# a boot-start driver built for Windows XP (it imports RtlGetVersion), which
# the OS loader leaves out on Windows 2000 and ExNtos.sys starts once the name
# is published (modules/exntos/exntos_bootdrivers.c); "XPBOOTT install" before a
# restart, "XPBOOTT check" after it.
clang $EXNTOS_CFLAGS ../test/xpbootdrivertest_driver.c -o xpbootdrivertest_driver.obj
lld-link /driver /subsystem:native,5.00 /osversion:5.00 /entry:DriverEntry /nodefaultlib /release /Brepro \
         /base:0x10000 xpbootdrivertest_driver.obj xpktest_ntoskrnl.lib /out:xpbootdrivertest.sys
clang $CFLAGS ../test/xpbootdrivertest.c -o xpbootdrivertest.obj
lld-link $LDEXE xpbootdrivertest.obj kernel32.lib advapi32.lib /out:xpbootdrivertest.exe
PES="$PES xpbootdrivertest.sys xpbootdrivertest.exe"

# XPWMIP.SYS + XPWMIT.EXE (test/xpwmiprovidertest_driver.c, test/xpwmiprovidertest.c):
# Windows XP's contract for a WMI provider that registers a callback, which
# ExNtos.sys keeps for the drivers built for Windows XP
# (modules/exntos/exntos_wmiprovider.c). The driver is linked as one built for
# Windows XP (subsystem 5.01): only such drivers are bound to it.
clang $EXNTOS_CFLAGS ../test/xpwmiprovidertest_driver.c -o xpwmiprovidertest_driver.obj
lld-link /driver /subsystem:native,5.01 /osversion:5.01 /entry:DriverEntry /nodefaultlib /release /Brepro \
         /base:0x10000 xpwmiprovidertest_driver.obj xpktest_ntoskrnl.lib /out:xpwmiprovidertest.sys
clang $CFLAGS ../test/xpwmiprovidertest.c -o xpwmiprovidertest.obj
lld-link $LDEXE xpwmiprovidertest.obj kernel32.lib advapi32.lib /out:xpwmiprovidertest.exe
PES="$PES xpwmiprovidertest.sys xpwmiprovidertest.exe"

# XPTRACE.SYS + XPTRACE.EXE (test/xptracetest_driver.c, test/xptracetest.c):
# Windows XP's event tracing and WMI -- message events from programs and from a
# driver built for Windows XP, the reader of trace files and live sessions, a
# session's flush, the WMI consumer routines of the kernel and of advapi32
# (exntos_trace.c, exntos_wmiquery.c, exntos_wmiprovider.c, exntdll_trace.c,
# exadvapi_trace*.c, exadvapi_etw.c, exadvapi_wmiclient.c), with a stress part.
# The driver is linked as one built for Windows XP.
clang $EXNTOS_CFLAGS -I../test ../test/xptracetest_driver.c -o xptracetest_driver.obj
lld-link /driver /subsystem:native,5.01 /osversion:5.01 /entry:DriverEntry /nodefaultlib /release /Brepro \
         /base:0x10000 xptracetest_driver.obj xpktest_ntoskrnl.lib xpktest_hal.lib /out:xptracetest.sys
clang $CFLAGS -I../test ../test/xptracetest.c -o xptracetest.obj
lld-link $LDEXE xptracetest.obj kernel32.lib advapi32.lib /out:xptracetest.exe
PES="$PES xptracetest.sys xptracetest.exe"

# TRACEEND.EXE + TRACEEND.DLL (test/traceendingtest.c, built twice): nobody waits
# for a program that listens to WMI and does not answer, or that is just ending
# with a DLL that takes its trace providers back in DllMain (ExAdvapi's
# exadvapi_wmidelivery.c in services.exe), on Windows XP and on Windows 2000.
clang $CFLAGS ../test/traceendingtest.c -o traceendingtest.obj
lld-link $LDEXE traceendingtest.obj kernel32.lib advapi32.lib /out:traceendingtest.exe
clang $CFLAGS -DTRACE_ENDING_DLL ../test/traceendingtest.c -o traceendingtest_dll.obj
lld-link $LDDLL /dll traceendingtest_dll.obj kernel32.lib advapi32.lib /noimplib /out:traceendingtest.dll
PES="$PES traceendingtest.exe traceendingtest.dll"

# GUARDT.EXE (test/guardedcalltest.c): ExCore's guarded calls (core/excore.c)
# end as a compiler's __try / __except blocks do -- noncontinuable exceptions,
# those of the RPC runtime, frames in between that have to be unwound --, on
# Windows 2000 and on Windows XP (there with ExCore.dll beside the program).
clang $CFLAGS -I../test ../test/guardedcalltest.c -o guardedcalltest.obj
lld-link $LDEXE guardedcalltest.obj kernel32.lib excore.lib /out:guardedcalltest.exe
PES="$PES guardedcalltest.exe"

# XPCODES.EXE (test/xpcontrolcodestest*.c): on-target test of the device control
# codes Windows XP's drivers answer and ExNtos.sys answers for Windows 2000's
# (exntos_ctlcodes.c and the files with the codes), on Windows XP and on
# Windows 2000.
XPCODES_OBJECTS=
for part in xpcontrolcodestest xpcontrolcodestest_cdrom xpcontrolcodestest_mount xpcontrolcodestest_ata \
            xpcontrolcodestest_usb xpcontrolcodestest_security xpcontrolcodestest_network \
            xpcontrolcodestest_dynamic \
            xpcontrolcodestest_write xpcontrolcodestest_stress; do
    clang $CFLAGS -I../test ../test/$part.c -o $part.obj
    XPCODES_OBJECTS="$XPCODES_OBJECTS $part.obj"
done
lld-link $LDEXE $XPCODES_OBJECTS kernel32.lib user32.lib advapi32.lib /out:xpcontrolcodestest.exe
PES="$PES xpcontrolcodestest.exe"

# XPWMIC.EXE (test/xpwmiclassestest*.c): on-target test of Windows XP's WMI
# classes -- the providers in ExWmiPrv.exe, Windows XP's proxy of a namespace,
# the classes, their values, methods and events, ordinary users, the event
# consumers, programs with a provider of their own, who may get whose events, what
# the service controller says about services, the consumers that work with many events,
# and all of it from many threads at once --, on Windows XP
# and on Windows 2000. Such a program's
# provider has the frame of the host's own ones (exwmiprv_own.c), and its part
# "/blocks" looks through objects as the host does (exwmiprv_objectblock.c). XPWLANT.SYS
# (test/xpwirelesstest_driver.c) is the wireless network adapter its part
# "/network" asks for, and XPWMICF.DLL (xpwmiclassestest_failingprovider.c) the
# provider that fails for its part "/again".
XPWMIC_OBJECTS=
for part in xpwmiclassestest xpwmiclassestest_classes xpwmiclassestest_proxy xpwmiclassestest_methods \
            xpwmiclassestest_events xpwmiclassestest_consumers xpwmiclassestest_filters xpwmiclassestest_performance xpwmiclassestest_drivers \
            xpwmiclassestest_machine xpwmiclassestest_usb xpwmiclassestest_network xpwmiclassestest_decoupled xpwmiclassestest_program \
            xpwmiclassestest_sinksecurity xpwmiclassestest_guard xpwmiclassestest_nocom xpwmiclassestest_pipe xpwmiclassestest_services xpwmiclassestest_like xpwmiclassestest_sessions \
            xpwmiclassestest_providers xpwmiclassestest_eventsystem xpwmiclassestest_scenarios xpwmiclassestest_blocks xpwmiclassestest_again \
            xpwmiclassestest_stress; do
    clang $CFLAGS -I../test ../test/$part.c -o $part.obj
    XPWMIC_OBJECTS="$XPWMIC_OBJECTS $part.obj"
done
clang $CFLAGS ../modules/exwmiprv/exwmiprv_own.c -o xpwmiclassestest_own.obj
clang $CFLAGS ../modules/exwmiprv/exwmiprv_objectblock.c -o xpwmiclassestest_objectblock.obj
XPWMIC_OBJECTS="$XPWMIC_OBJECTS xpwmiclassestest_own.obj xpwmiclassestest_objectblock.obj"
lld-link $LDEXE $XPWMIC_OBJECTS kernel32.lib advapi32.lib ole32.lib oleaut32.lib /out:xpwmiclassestest.exe
clang $EXNTOS_CFLAGS -I../test ../test/xpwirelesstest_driver.c -o xpwirelesstest_driver.obj
lld-link /driver /subsystem:native,5.00 /osversion:5.00 /entry:DriverEntry /nodefaultlib /release /Brepro \
         /base:0x10000 xpwirelesstest_driver.obj ntoskrnl.lib xpwlantest_ndis.lib /out:xpwirelesstest.sys
clang $CFLAGS -I../test ../test/xpwmiclassestest_failingprovider.c -o xpwmiclassestest_failingprovider.obj
printf 'LIBRARY XPWMICF.DLL\nEXPORTS\nDllGetClassObject=GetClassObject\n' > xpwmifailingprovider.def
lld-link $LDDLL /base:0x3F400000 /dll /noimplib xpwmiclassestest_failingprovider.obj kernel32.lib /def:xpwmifailingprovider.def /out:xpwmifailingprovider.dll
PES="$PES xpwmiclassestest.exe xpwmifailingprovider.dll xpwirelesstest.sys"

# CTLMAP.EXE (test/controlcodemap.c): which control codes the drivers of the
# running system know, for tools/compare_control_codes.py -- Windows XP's
# report beside Windows 2000's shows the codes that are missing.
clang $CFLAGS ../test/controlcodemap.c -o controlcodemap.obj
lld-link $LDEXE controlcodemap.obj kernel32.lib ntdll.lib /out:controlcodemap.exe
PES="$PES controlcodemap.exe"

# XPPNPP.SYS + XPPNP0.SYS + XPPNPT.EXE (test/xppnpdrivertest_driver.c,
# test/xppnpdrivertest.c): Windows XP's rule for a Plug and Play driver started
# before any device uses it (modules/exntos/exntos_driverload.c) -- the same
# driver built for Windows XP (subsystem 5.01) and for Windows 2000 (5.00).
clang $EXNTOS_CFLAGS ../test/xppnpdrivertest_driver.c -o xppnpdrivertest_driver.obj
lld-link /driver /subsystem:native,5.01 /osversion:5.01 /entry:DriverEntry /nodefaultlib /release /Brepro \
         /base:0x10000 xppnpdrivertest_driver.obj xpktest_ntoskrnl.lib /out:xppnpdrivertest.sys
lld-link /driver /subsystem:native,5.00 /osversion:5.00 /entry:DriverEntry /nodefaultlib /release /Brepro \
         /base:0x10000 xppnpdrivertest_driver.obj xpktest_ntoskrnl.lib /out:xppnpdrivertest0.sys
clang $CFLAGS ../test/xppnpdrivertest.c -o xppnpdrivertest.obj
lld-link $LDEXE xppnpdrivertest.obj kernel32.lib advapi32.lib /out:xppnpdrivertest.exe
PES="$PES xppnpdrivertest.sys xppnpdrivertest0.sys xppnpdrivertest.exe"

# DEVREST.SYS + DEVREST.EXE (test/devicerestarttest_driver.c and .h,
# test/devicerestarttest.c): Windows XP's restart of a device whose driver has
# reported a failure (modules/exntos/exntos_devicerestart.c) -- the driver of a
# device that fails on request, built for Windows 2000.
clang $EXNTOS_CFLAGS ../test/devicerestarttest_driver.c -o devicerestarttest_driver.obj
lld-link /driver /subsystem:native,5.00 /osversion:5.00 /entry:DriverEntry /nodefaultlib /release /Brepro \
         /base:0x10000 devicerestarttest_driver.obj xpktest_ntoskrnl.lib /out:devicerestarttest.sys
clang $CFLAGS ../test/devicerestarttest.c -o devicerestarttest.obj
lld-link $LDEXE devicerestarttest.obj kernel32.lib advapi32.lib setupapi.lib /out:devicerestarttest.exe
PES="$PES devicerestarttest.sys devicerestarttest.exe"

# MSDESC.EXE (test/usbmsdescriptorstest.c, with test/usbmsdescriptorstest.inf):
# Microsoft's descriptors of USB devices (modules/exntos/exntos_usbmsdescriptors.c).
# The devices are programs (harness/usb_test_devices.py).
clang $CFLAGS ../test/usbmsdescriptorstest.c -o usbmsdescriptorstest.obj
lld-link $LDEXE usbmsdescriptorstest.obj kernel32.lib advapi32.lib setupapi.lib /out:usbmsdescriptorstest.exe
PES="$PES usbmsdescriptorstest.exe"

# XPDRVSP.SYS + XPDRVST.EXE (test/xpdrvsettingstest_driver.c and .rc,
# test/xpdrvsettingstest.c): the settings ExNtos.sys writes for a vendor's
# driver built for Windows XP before its DriverEntry runs
# (modules/exntos/exntos_drivercompat.c) -- the probe driver carries the
# version resource the table names.
clang $EXNTOS_CFLAGS ../test/xpdrvsettingstest_driver.c -o xpdrvsettingstest_driver.obj
llvm-rc /FO xpdrvsettingstest_driver.res ../test/xpdrvsettingstest_driver.rc
lld-link /driver /subsystem:native,5.01 /osversion:5.01 /entry:DriverEntry /nodefaultlib /release /Brepro \
         /base:0x10000 xpdrvsettingstest_driver.obj xpdrvsettingstest_driver.res xpktest_ntoskrnl.lib \
         /out:xpdrvsettingstest.sys
clang $CFLAGS ../test/xpdrvsettingstest.c -o xpdrvsettingstest.obj
lld-link $LDEXE xpdrvsettingstest.obj kernel32.lib advapi32.lib /out:xpdrvsettingstest.exe
PES="$PES xpdrvsettingstest.sys xpdrvsettingstest.exe"

# XPHIDP.SYS + XPHIDT.EXE (test/xphidpresencetest_driver.c and .h,
# test/xphidpresencetest.c): Windows XP's HidNotifyPresence, DllInitialize and
# DllUnload of hidclass.sys (modules/exntos/exntos_hidclass.c) -- the minidriver
# of a virtual HID device, linked as a driver built for Windows XP, which comes
# and goes while programs use it; "XPHIDT <seconds>" adds the stress runs.
clang $EXNTOS_CFLAGS ../test/xphidpresencetest_driver.c -o xphidpresencetest_driver.obj
lld-link /driver /subsystem:native,5.01 /osversion:5.01 /entry:DriverEntry /nodefaultlib /release /Brepro \
         /base:0x10000 xphidpresencetest_driver.obj xpktest_ntoskrnl.lib hal.lib xphidtest_hidclass.lib \
         /out:xphidpresencetest.sys
clang $CFLAGS ../test/xphidpresencetest.c -o xphidpresencetest.obj
lld-link $LDEXE xphidpresencetest.obj kernel32.lib advapi32.lib setupapi.lib /out:xphidpresencetest.exe
PES="$PES xphidpresencetest.sys xphidpresencetest.exe"

# XPDVP.SYS + XPDVD.DLL + XPDVT.EXE (test/xpdualviewtest_driver.c,
# test/xpdualviewtest_display.c, test/xpdualviewtest.c and .h): Windows XP's
# VideoPortCreateSecondaryDisplay (modules/exntos/exntos_dualview.c,
# exntos_displaychange.c) -- the miniport of QEMU's bochs-display adapter,
# linked as a driver built for Windows XP, which shows two independent
# displays, and a display driver that takes part in the drawing; the program
# installs them, changes the desktop in every way and compares what is shown
# and what the drivers are asked. "XPDVT stress <seconds>" is the stress run.
clang $EXNTOS_CFLAGS ../test/xpdualviewtest_driver.c -o xpdualviewtest_driver.obj
lld-link /driver /subsystem:native,5.01 /osversion:5.01 /entry:DriverEntry /nodefaultlib /release /Brepro \
         /base:0x10000 xpdualviewtest_driver.obj xpktest_ntoskrnl.lib hal.lib xpdvtest_videoprt.lib \
         /out:xpdualviewtest.sys
clang $EXNTOS_CFLAGS ../test/xpdualviewtest_display.c -o xpdualviewtest_display.obj
lld-link /driver /dll /subsystem:native,5.00 /osversion:5.00 /entry:DrvEnableDriver /nodefaultlib /noimplib /release \
         /Brepro /base:0x10000 xpdualviewtest_display.obj xpdvtest_win32k.lib /out:xpdualviewtest_display.dll
clang $CFLAGS ../test/xpdualviewtest.c -o xpdualviewtest.obj
lld-link $LDEXE xpdualviewtest.obj kernel32.lib advapi32.lib setupapi.lib user32.lib gdi32.lib /out:xpdualviewtest.exe
PES="$PES xpdualviewtest.sys xpdualviewtest_display.dll xpdualviewtest.exe"

# XPPNLD.SYS + XPPNLK.SYS + XPPANEL.EXE (test/xppaneltest_display.c,
# test/xppaneltest_probe.c, test/xppaneltest.c and .h): the brightness of a
# notebook's panel (modules/exntos/exntos_brightness.c). A display miniport
# built for Windows 2000 whose adapter has a panel, a driver that asks the
# panel itself, and the program. The virtual machine's panel, mains adapter and
# battery are the ACPI table test/xppaneltest.asl (iasl compiles it).
clang $EXNTOS_CFLAGS -I../test ../test/xppaneltest_display.c -o xppaneltest_display.obj
lld-link /driver /subsystem:native,5.00 /osversion:5.00 /entry:DriverEntry /nodefaultlib /release /Brepro \
         /base:0x10000 xppaneltest_display.obj xpktest_ntoskrnl.lib xpdvtest_videoprt.lib /out:xppaneltest_display.sys
clang $EXNTOS_CFLAGS -I../test ../test/xppaneltest_probe.c -o xppaneltest_probe.obj
lld-link /driver /subsystem:native,5.00 /osversion:5.00 /entry:DriverEntry /nodefaultlib /release /Brepro \
         /base:0x10000 xppaneltest_probe.obj ntoskrnl.lib /out:xppaneltest_probe.sys
clang $CFLAGS -I../test ../test/xppaneltest.c -o xppaneltest.obj
lld-link $LDEXE xppaneltest.obj kernel32.lib advapi32.lib setupapi.lib /out:xppaneltest.exe
PES="$PES xppaneltest_display.sys xppaneltest_probe.sys xppaneltest.exe"

# XPLOCNT.EXE (test/xplocalizednametest.c and .rc): Windows XP's
# SHSetLocalizedName, which the augmented shell32 publishes from ExShell
# (modules/exshell/exshell_localizedname.c) -- the program's own string table
# is the resource module of the localized names it sets.
clang $CFLAGS ../test/xplocalizednametest.c -o xplocalizednametest.obj
llvm-rc /FO xplocalizednametest.res ../test/xplocalizednametest.rc
lld-link $LDEXE xplocalizednametest.obj xplocalizednametest.res kernel32.lib advapi32.lib /out:xplocalizednametest.exe
PES="$PES xplocalizednametest.exe"

# VISTAEHT.EXE (test/vistaehtest*.c / .cpp / .S): Windows Vista's exception
# handling in msvcrt.dll, which the augmented msvcrt publishes from ExMsvcrt
# (modules/exmsvcrt/exmsvcrt_cxxeh.c, exmsvcrt_eh4.c), imported as a program
# built for Vista imports it. The C++ parts are compiled as C++ for the
# Microsoft ABI -- with synchronous exceptions (/EHs: __CxxFrameHandler3 with
# the /EHs flag) and with asynchronous ones (/EHa: -fasync-exceptions) --
# against the runtime's own _CxxThrowException; the structured-exception
# frames (vistaehtest_seh4.S) are written in Visual C++ 2005's EH4 layout and
# the exception-specification frames (vistaehtest_es.S) in Visual C++ 2003's
# /d1ESrt form, which no current compiler emits; vistaehtest_crt.c is what
# Microsoft's static library would add (type_info's vftable, the security
# cookie and _except_handler4).
VISTAEH_CXXFLAGS="-x c++ -std=c++17 -fexceptions -fcxx-exceptions"
clang $CFLAGS ../test/vistaehtest.c -o vistaehtest.obj
clang $CFLAGS ../test/vistaehtest_crt.c -o vistaehtest_crt.obj
clang $CFLAGS $VISTAEH_CXXFLAGS ../test/vistaehtest_cxx.cpp -o vistaehtest_cxx.obj
clang $CFLAGS $VISTAEH_CXXFLAGS -fasync-exceptions ../test/vistaehtest_async.cpp -o vistaehtest_async.obj
clang --target=i686-windows-msvc -c -x assembler-with-cpp -I$INC ../test/vistaehtest_seh4.S -o vistaehtest_seh4.obj
clang --target=i686-windows-msvc -c -x assembler-with-cpp -I$INC ../test/vistaehtest_es.S -o vistaehtest_es.obj
lld-link $LDEXE vistaehtest.obj vistaehtest_crt.obj vistaehtest_cxx.obj vistaehtest_async.obj vistaehtest_seh4.obj \
         vistaehtest_es.obj kernel32.lib msvcrt.lib /out:vistaehtest.exe
PES="$PES vistaehtest.exe"

# HTTPAPIT.EXE (test/httpapitest.c): Windows XP's HTTP Server API -- httpapi.dll
# and http.sys from the user's XP media over ExNtos.sys's kernel exports -- a
# URL reservation round trip and one loopback request and response.
clang $CFLAGS ../test/httpapitest.c -o httpapitest.obj
lld-link $LDEXE httpapitest.obj kernel32.lib ws2_32.lib advapi32.lib /out:httpapitest.exe
PES="$PES httpapitest.exe"

# CATRMT.EXE (test/catremovetest.c): Windows XP's CryptCATAdminRemoveCatalog
# and CryptCATAdminResolveCatalogPath (ExTrust, through the augmented
# wintrust) -- a genuine catalog added to the driver catalogs under a test
# name, resolved, removed, and Windows XP's answers for the edge cases.
clang $CFLAGS ../test/catremovetest.c -o catremovetest.obj
lld-link $LDEXE catremovetest.obj kernel32.lib /out:catremovetest.exe
PES="$PES catremovetest.exe"

# RPCUNRT.EXE (test/rpcunregistertest.c): Windows XP's RpcServerUnregisterIfEx
# (ExRpcrt4, through the augmented rpcrt4) -- an RPC server and its own client
# on ncalrpc and loopback TCP: an interface's strict context handles destroyed
# (run down or not, as asked), the other interface's and the non-strict ones
# kept, and Windows XP's answers for the argument checks.
clang $CFLAGS ../test/rpcunregistertest.c -o rpcunregistertest.obj
lld-link $LDEXE rpcunregistertest.obj kernel32.lib /out:rpcunregistertest.exe
PES="$PES rpcunregistertest.exe"

# RPCCALLR.EXE (test/rpccallertest.c): Windows XP's RpcServerInqCallAttributesW
# and A (ExRpcrt4) -- an RPC server asks who calls it, over ncalrpc, over
# loopback TCP with and without authentication, and in its security callback.
clang $CFLAGS ../test/rpccallertest.c -o rpccallertest.obj
lld-link $LDEXE rpccallertest.obj kernel32.lib /out:rpccallertest.exe
PES="$PES rpccallertest.exe"

# LOGONEXT.EXE (test/logonuserextest.c): Windows XP's LogonUserExW / LogonUserExA
# (ExAdvapi, through the augmented advapi32) -- run as LocalSystem by a
# temporary service of its own (Windows 2000's LSA serves TCB holders only):
# interactive and network logons of a temporary local account with the
# profile, the logon SID and the quota limits, and Windows XP's refusals.
clang $CFLAGS ../test/logonuserextest.c -o logonuserextest.obj
lld-link $LDEXE logonuserextest.obj kernel32.lib /out:logonuserextest.exe
PES="$PES logonuserextest.exe"

# KRNLVER.EXE (test/kernelversiontest.c): the versions of ntoskrnl.exe and
# kernel32.dll in a presented process (modules/excompat/exc_systemfiles.c) --
# not presented, their version blocks are the files' own byte for byte;
# presented as Windows XP SP3 (/given, after ExCompatCfg /set KRNLVER.EXE xpsp3
# or through ExSpoof), they carry 5.1.2600.5512 by every name of the file, while
# a copy of the file and another system file keep their own. Links user32 so AppInit_DLLs
# loads ExCompat into it.
clang $CFLAGS ../test/kernelversiontest.c -o kernelversiontest.obj
lld-link $LDEXE kernelversiontest.obj kernel32.lib user32.lib version.lib advapi32.lib /out:kernelversiontest.exe
PES="$PES kernelversiontest.exe"

# KAVUTEST.EXE (test/kavusertest.c): the Windows XP user-mode functions
# Kaspersky Anti-Virus 2019 imports and Windows 2000 lacks -- psapi's
# EnumPageFilesW / A, crypt32's CryptSIPRetrieveSubjectGuidForCatalogFile,
# rpcrt4's RpcServerInqCallAttributesA, setupapi's SetupVerifyInfFileW / A and
# SetupUninstallOEMInfW / A (a test INF copied in and removed), ntdll's
# NtCreateKeyedEvent -- each taken from its system DLL by name; the same
# answers on Windows XP SP3 and on Windows 2000 with ExWrapper.
clang $CFLAGS ../test/kavusertest.c -o kavusertest.obj
lld-link $LDEXE kavusertest.obj kernel32.lib /out:kavusertest.exe
PES="$PES kavusertest.exe"

# MSIUI.EXE (test/msiuitest.c): Windows Installer's external user interface --
# the messages an installation run in the Windows Installer service sends back
# to the program's handler (MsiSetExternalUIRecord / MsiSetExternalUI), and the
# restart question a handler answers "No" (ERROR_SUCCESS_REBOOT_REQUIRED, not a
# restart), and the EXE custom actions Windows Installer 4.5 starts with a
# token from SaferComputeTokenFromLevel. Its three packages, MSIUI1.MSI,
# MSIUI2.MSI and MSIUI3.MSI (one registry value; the second asks for a restart;
# the third runs an immediate, a deferred and a LocalSystem EXE custom action),
# are built from test/msiui/ with msitools' msibuild when it is installed; the
# built packages are kept beside the program otherwise. Links user32 so
# AppInit_DLLs loads ExCompat into it.
clang $CFLAGS ../test/msiuitest.c -o msiuitest.obj
lld-link $LDEXE msiuitest.obj kernel32.lib user32.lib /out:msiuitest.exe
PES="$PES msiuitest.exe"
if command -v msibuild >/dev/null 2>&1; then
    bash ../test/msiui/build-msi.sh .
fi

# PKGVER.EXE (test/packageversiontest.c): a package is told the Windows version
# its program sees (modules/exmsi) -- at the installation, a repair, a change
# with dialogs, an upgrade and the removal, by itself, by msiexec.exe, by a
# remembered program and by ExSpoof.exe --, or one that it takes; which Windows
# a package asks for (modules/exspoof/exspoof_package.c); and ExMsi's
# evaluator of launch conditions (modules/exmsi/exmsi_condition.c) beside
# Windows Installer's own. Its packages (PKGXP.MSI,
# PKGANY.MSI, PKGNEW.MSI, PKGRST.MSI, PKGNT7.MSI; PKGASK.MSI, PKGOLD.MSI and
# PKGX64.MSI are only looked at) are made from test/packageversion/ with msitools' msibuild
# when it is installed; the built packages are kept beside the program
# otherwise. Links user32 so AppInit_DLLs loads ExCompat into it.
clang $CFLAGS ../test/packageversiontest.c -o packageversiontest.obj
clang $CFLAGS -I../modules/exspoof ../modules/exspoof/exspoof_package.c -o packageversiontest_package.obj
clang $CFLAGS ../modules/exmsi/exmsi_condition.c -o packageversiontest_condition.obj
lld-link $LDEXE packageversiontest.obj packageversiontest_package.obj packageversiontest_condition.obj kernel32.lib user32.lib advapi32.lib /out:packageversiontest.exe
PES="$PES packageversiontest.exe"
clang $CFLAGS ../test/packageversion/packageversionaction.c -o packageversionaction.obj
lld-link $LDDLL /dll packageversionaction.obj kernel32.lib advapi32.lib \
    /def:../test/packageversion/packageversionaction.def /noimplib /out:packageversionaction.dll
python3 ../tools/fix_w2k_bss.py packageversionaction.dll             # before it goes into the packages
PES="$PES packageversionaction.dll"
if command -v msibuild >/dev/null 2>&1; then
    python3 ../test/packageversion/build_packages.py packageversionaction.dll .
fi

# NEWERNT.EXE (test/newernttest.c): "Run as newer NT" -- ExSpoof /newer gives
# programs the oldest Windows that is enough for them, ExSpoofGui /newer offers
# a newer one to a program that refuses (this program plays the user), the
# entries of Windows Explorer's menu that Setup makes, and ExCompatCfg's names
# of the same Windows (modules/exspoof, modules/exspoofgui). The programs it
# starts are copies it makes of itself and of NEWERNTC.EXE, the same source
# without user32: links user32 so AppInit_DLLs loads ExCompat into the one and
# not into the other.
clang $CFLAGS ../test/newernttest.c -o newernttest.obj
printf 'LIBRARY shell32.dll\nEXPORTS\n    ShellExecuteExW@4\n' > newernttest_shell32.def
llvm-dlltool -m i386 -k -d newernttest_shell32.def -l newernttest_shell32.lib
lld-link $LDEXE newernttest.obj kernel32.lib user32.lib advapi32.lib newernttest_shell32.lib /out:newernttest.exe
clang $CFLAGS -DNEWERNT_CONSOLE_ONLY ../test/newernttest.c -o newernttest_console.obj
lld-link $LDEXE newernttest_console.obj kernel32.lib /out:newernttest_console.exe
PES="$PES newernttest.exe newernttest_console.exe"

# PRNDRV.EXE (test/printdrivertest.c): Windows XP SP2's AddPrinterDriverEx flag
# APD_COPY_FROM_DIRECTORY (ExSpool) -- an installed driver's files installed
# from a folder of their own, wide and ANSI, the printer driver directory left
# as it was, and Windows XP's refusals. Links user32 so AppInit_DLLs loads
# ExCompat into it.
clang $CFLAGS ../test/printdrivertest.c -o printdrivertest.obj
lld-link $LDEXE printdrivertest.obj kernel32.lib user32.lib /out:printdrivertest.exe
PES="$PES printdrivertest.exe"
# SSE2MATH.EXE (test/sse2mathtest.c): Windows XP's SSE2 math routines in
# msvcrt.dll -- _set_SSE2_enable and, once it is on, ceil / floor / modf /
# atan / exp / log / log10 / pow and _CIpow / _CIexp answering bit for bit as
# Windows XP SP3's msvcrt (its answers, from the CPU emulator, are the expected
# values), errno and the program's _matherr in the special cases
# (modules/exmsvcrt/exmsvcrt_sse2math.c / .S on Windows 2000).
clang $CFLAGS ../test/sse2mathtest.c -o sse2mathtest.obj
lld-link $LDEXE sse2mathtest.obj kernel32.lib msvcrt.lib /out:sse2mathtest.exe
PES="$PES sse2mathtest.exe"

# SAFERTOK.EXE (test/safertokentest.c): Windows XP's Safer token computation,
# SaferComputeTokenFromLevel (ExAdvapi, modules/exadvapi/exadvapi_safertoken.c
# on Windows 2000), for the process's own token at each of the five levels --
# the deny-only groups, privileges, restricting SIDs, owner, default DACL and
# Safer flags of each, the inert token Windows Installer 4.5 asks for and a
# program started with it -- and Windows XP's NtCompareTokens (ExNtdll).
# Everything it calls is looked up at run time, so it reports on a system
# without the functions instead of failing to load.
clang $CFLAGS ../test/safertokentest.c -o safertokentest.obj
lld-link $LDEXE safertokentest.obj kernel32.lib /out:safertokentest.exe
PES="$PES safertokentest.exe"

# SVCPROFT.EXE (test/svcprofiletest.c): the profiles of the service accounts
# LocalService and NetworkService as Windows XP's userenv makes and loads them
# (modules/exadvapi/exadvapi_svcprofile.c on Windows 2000): the profile
# folder's and the hive's security, the policy keys, the per-user classes hive
# and its link -- and, from a service of each account, its Local AppData
# through SHGetFolderPath (what WPF's setup asks), a file and registry keys
# written in its own profile. Windows XP SP3 gives the expected answers.
clang $CFLAGS ../test/svcprofiletest.c -o svcprofiletest.obj
lld-link $LDEXE svcprofiletest.obj kernel32.lib advapi32.lib /out:svcprofiletest.exe
PES="$PES svcprofiletest.exe"

# ACCTNAME.EXE (test/acctnametest.c): Windows XP's service accounts
# LocalService / NetworkService by name and by SID through LookupAccountName,
# LookupAccountSid, LsaLookupNames, LsaLookupSids and the RPC runtime's
# mutual-authentication lookup (modules/exadvapi/exadvapi_sid.c on Windows
# 2000; Windows XP SP3's own LSA gives the expected answers).
clang $CFLAGS ../test/acctnametest.c -o acctnametest.obj
lld-link $LDEXE acctnametest.obj kernel32.lib /out:acctnametest.exe
PES="$PES acctnametest.exe"

# SVCACCT.EXE (test/serviceaccounttest.c): services that run as the two, made,
# changed, read, started and changed again through advapi32's functions, as an
# installer does it (modules/exadvapi/exadvapi_serviceaccounts.c on Windows
# 2000), with a stress part.
clang $CFLAGS ../test/serviceaccounttest.c -o serviceaccounttest.obj
lld-link $LDEXE serviceaccounttest.obj kernel32.lib advapi32.lib excore.lib /out:serviceaccounttest.exe
PES="$PES serviceaccounttest.exe"

# FILETRST.EXE (test/filetrusttest.c): does Windows File Protection know every
# protected file ExWrapper has replaced, in system32 and in its cache, and does
# it put a damaged one right again? The question is Windows' own
# (modules/exsetupgui/exwfpverdict.c, which the installer asks, too).
clang $CFLAGS -I../modules/exsetupgui ../test/filetrusttest.c -o filetrusttest.obj
clang $CFLAGS -I../modules/exsetupgui ../modules/exsetupgui/exwfpverdict.c -o exwfpverdict.obj
lld-link $LDEXE filetrusttest.obj exwfpverdict.obj kernel32.lib advapi32.lib excore.lib /out:filetrusttest.exe
PES="$PES filetrusttest.exe"

# SYSPARAM.EXE (test/sysparamtest.c): Windows XP's six per-user DWORD system
# parameters through SystemParametersInfo (the ClearType settings WPF 4 reads,
# the focus border, ClickLockTime) and IsWindowInDestroy
# (modules/exuser/exuser_sysparams.c and exuser_windowstate.c on Windows 2000).
clang $CFLAGS ../test/sysparamtest.c -o sysparamtest.obj
lld-link $LDEXE sysparamtest.obj kernel32.lib advapi32.lib /out:sysparamtest.exe
PES="$PES sysparamtest.exe"

# TSFTEST.EXE (test/tsftest.c): Windows XP's Text Services Framework
# (msctf.dll, from the user's Windows XP media) as WPF uses it, and ntdll's
# RtlUnhandledExceptionFilter it imports (ExNtdll on Windows 2000).
clang $CFLAGS ../test/tsftest.c -o tsftest.obj
lld-link $LDEXE tsftest.obj kernel32.lib advapi32.lib /out:tsftest.exe
PES="$PES tsftest.exe"

# XPSPRINT.EXE (test/xpsprinttest.c): a page printed to the "Microsoft XPS
# Document Writer" that the .NET Framework 3.0 XPS pack installs (the output
# file named in the DOCINFO), and the XPS package it becomes. For a machine
# with .NET 3.0 (the lab's .NET batches run it). Links user32 so AppInit_DLLs
# loads ExCompat into it.
clang $CFLAGS ../test/xpsprinttest.c -o xpsprinttest.obj
lld-link $LDEXE xpsprinttest.obj kernel32.lib user32.lib gdi32.lib /out:xpsprinttest.exe
PES="$PES xpsprinttest.exe"

echo "== apply Windows 2000 loader fix-ups =="
python3 "$TOOLS/fix_w2k_bss.py" $PES
python3 "$TOOLS/fix_forwarders.py" $PES

echo "== the modules' slots in their address block (see the top of this file) =="
# ExCore and every module of the MODULES list; ExCompat and ExVersion
# (build-excompat.sh) are checked with them when they are there.
slot_checked="ExCore.dll"
for entry in $MODULES; do slot_checked="$slot_checked $(echo "$entry" | cut -d: -f2).dll"; done
for extra in ExCompat.dll ExVersion.dll; do [ -f "$extra" ] && slot_checked="$slot_checked $extra"; done
python3 "$TOOLS/check_module_slots.py" $slot_checked

echo
echo "== build complete =="
for pe in $PES; do printf "   %6s  %s\n" "$(stat -c%s $pe)" "$pe"; done
