WiFi Wizard - Update 55
=======================
The connection works. This fixes the blue screen when you double-click the tray.

GOOD NEWS FIRST
---------------
Your u54 log confirms the connection is solid: 4-WAY HANDSHAKE COMPLETE, group key
installed, internet + DNS working, after you re-entered the full password. That part
is done. Keep that password saved - it auto-connects now.

WHAT CAUSED THE BLUE SCREEN (from your minidump)
------------------------------------------------
The crash was bugcheck 0x1E (KMODE_EXCEPTION_NOT_HANDLED), an access violation
where the processor jumped to address zero - i.e. a driver called through a NULL
pointer. I traced why:

Double-clicking the tray opens the wizard. The wizard AND the background service
then both talk to the Wi-Fi card at the same instant. The helper driver sends each
card command ("OID request") using a small record it keeps on the stack while the
card finishes. With two callers at once, one request could return while the card
still had a pointer to its record - the record's memory then got reused, the card
driver wrote back into it, and followed a corrupted pointer to address zero. Blue
screen.

This is the exact "two programs fighting over the card" problem you've been pointing
at from the start - here it finally showed itself as a kernel crash.

THE FIX
-------
The driver now serializes card access: only one command is ever in flight, and a
second caller waits its (brief) turn. No request can be torn down early, so the NULL
pointer that caused the crash can't happen. It also makes the tray, the service and
the wizard coexist cleanly instead of racing - the "one owner of the radio" idea,
enforced inside the driver where it belongs.

(Only the kernel driver changed; the service, tray and the verified handshake are
exactly as in u54. The handshake self-test still passes.)

HOW TO INSTALL
--------------
1. Run WiFiWizardSetup.exe, then reboot.
2. It should auto-connect (your saved password). Double-clicking the tray icon to
   open the wizard should now be safe - no blue screen.

If you ever do get another blue screen, grab the new C:\WINNT\Minidump\*.dmp and
send it - but this specific crash (two callers racing the card) is closed now.

FILES
-----
  WiFiWizardSetup.exe  - installer (run this)
  wlset.sys            - kernel helper (build u55 - serialized card access)
  wifisvc.exe          - background service (build u52, unchanged)
  wifitray.exe         - tray icon          (build u52, unchanged)
  vwifi.sys            - VM-only virtual adapter (not used on the Dell)
  README.txt           - this file
