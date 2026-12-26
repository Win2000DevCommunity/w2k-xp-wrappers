#!/usr/bin/env python3
"""
xp_programs_payload.py -- take MSConfig and the games of Windows XP that
Windows 2000 does not have from your own Windows XP SP3 media, for the
ExWrapper installer.

Windows 2000 comes with Solitaire, FreeCell, Minesweeper and Pinball; Windows
XP adds two card games and five games played over the Internet. It also has the
System Configuration Utility, MSConfig, which Windows 2000 never had. They run
on Windows 2000 + ExWrapper as they are (DEFERRED_LOWLEVEL.md B46). The files
are Microsoft's: this tool takes them from the user's own Windows XP SP3 media,
where the CD's I386 folder holds each one compressed. Windows XP's own setup
puts them here (pchealth.inf, layout.inf, games.inf and igames.inf on the CD):

  MSConfig (pchealth.inf, layout.inf)
    msconfig.exe  the System Configuration Utility (5.1.2600.x)
                                        -> <Windows>\\PCHealth\\HelpCtr\\Binaries
    msconfig.chm  its help                                   -> <Windows>\\Help
    xpsp3res.dll  Service Pack 3's texts and dialogs: MSConfig's "Tools" page
                  and the names of the tools on it. Without it MSConfig leaves
                  the page out                                      -> system32
  The card games (games.inf)
    mshearts.exe, mshearts.chm  Hearts (5.1.2600.x)     -> system32 and Help
    spider.exe, spider.chm      Spider Solitaire (5.1.2600.x)
                                                        -> system32 and Help
  The Internet games (igames.inf) -> <Program Files>\\MSN Gaming Zone\\Windows
    zClientm.exe  the client all five share: an out-of-process COM server
                  ("zClientm.exe /regserver")
    ZNetM.dll, Cmnclim.dll, zoneclim.dll, Cmnresm.dll, ZCorem.dll,
    zonelibM.dll, UniAnsi.dll, zeeverm.dll                   its libraries
    <game>.dll, <game>res.dll, <game>zm.exe   each game's rules, pictures and
                  texts, and the program that starts it: bckg (Backgammon),
                  chkr (Checkers), hrtz (Hearts), rvse (Reversi), shvl (Spades)
    <game>.chm    each game's help                           -> <Windows>\\Help

The installer (Section 10n of modules/exsetupgui/exwrapsetup.c) puts them there
as shared files, registers the client and the programs' names for Start -> Run,
and adds the games to the Start menu's games.

Usage:
    python3 tools/xp_programs_payload.py SOURCE [OUTPUT]

SOURCE is a Windows XP SP3 x86 CD image (.iso, read with 7z), that CD's root
folder or its I386 folder. OUTPUT defaults to build/xp_programs
(assemble_package.sh copies it into the package's xpprogs\\ folder). The games
speak the language of the media they are taken from.

Each program file is checked to be an x86 PE image of the expected release and
each help file to be a compiled HTML help file, so a file from the wrong place
is refused.
"""
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from xp_winsxs_payload import PayloadError  # noqa: E402
from xp_system_payload import collect, write_payload  # noqa: E402

REPOSITORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_OUTPUT = os.path.join(REPOSITORY, "build", "xp_programs")

# The release of Windows XP's own programs, and the one of the Internet games
# (1.2.626.1; two of their libraries are 1.2.629.1).
WINDOWS_XP_VERSION = (5, 1, 2600)
INTERNET_GAMES_VERSION = (1, 2)
HELP_FILE = None                              # checked by its signature instead

# The Internet games by the short name their files share.
INTERNET_GAMES = ("bckg", "chkr", "hrtz", "rvse", "shvl")


def compressed_name(name):
    """A file's name in the CD's I386 folder: the last character is '_'."""
    return name[:-1].upper() + "_"


def payload_table():
    """The files as xp_system_payload.PAYLOAD lists its own: (name in the
    payload, compressed name on the CD, the leading parts of its version)."""
    files = [
        ("msconfig.exe", WINDOWS_XP_VERSION),
        ("msconfig.chm", HELP_FILE),
        ("xpsp3res.dll", WINDOWS_XP_VERSION),
        ("mshearts.exe", WINDOWS_XP_VERSION),
        ("mshearts.chm", HELP_FILE),
        ("spider.exe", WINDOWS_XP_VERSION),
        ("spider.chm", HELP_FILE),
    ]
    # igames.inf's ShellFiles, with the capitals it gives them.
    files += [(name, INTERNET_GAMES_VERSION) for name in
              ("zClientm.exe", "ZNetM.dll", "Cmnclim.dll", "zoneclim.dll", "Cmnresm.dll", "ZCorem.dll",
               "zonelibM.dll", "UniAnsi.dll", "zeeverm.dll")]
    for game in INTERNET_GAMES:
        files += [(game + ".dll", INTERNET_GAMES_VERSION),
                  (game + "res.dll", INTERNET_GAMES_VERSION),
                  (game + "zm.exe", INTERNET_GAMES_VERSION),
                  (game + ".chm", HELP_FILE)]
    return tuple((name, compressed_name(name), version) for name, version in files)


def main(arguments):
    if len(arguments) not in (1, 2) or arguments[0] in ("-h", "--help"):
        print(__doc__.strip())
        return 2
    source = os.path.abspath(arguments[0])
    output = os.path.abspath(arguments[1]) if len(arguments) == 2 else DEFAULT_OUTPUT
    if not os.path.exists(source):
        print("error: %s does not exist" % source, file=sys.stderr)
        return 1
    workspace = tempfile.mkdtemp(prefix="xp-programs-")
    try:
        files, origin = collect(source, workspace, payload_table())
        write_payload(files, output)
    except PayloadError as error:
        print("error: %s" % error, file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(workspace, ignore_errors=True)
    total = sum(len(data) for data, _ in files.values())
    print("MSConfig and Windows XP's games: %d files (%.1f MB) from %s -> %s"
          % (len(files), total / 1048576.0, origin, output))
    for name in sorted(files, key=str.lower):
        print("   %-14s %8d  %s" % (name, len(files[name][0]), files[name][1]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
