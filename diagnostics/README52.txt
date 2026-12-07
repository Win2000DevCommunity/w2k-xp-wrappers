WiFi Wizard - Update 52
=======================
The tray icon, fixed properly this time - and I'll own the u51 mistake.

WHAT WENT WRONG IN u51 (from your log)
--------------------------------------
Boot 1 worked, then on boot 2 there was no tray at all. Two real bugs, one of them
mine:

 1. The installer was launching the WRONG program after install. It ran
    wifisvc.exe (the background service binary) as a plain app, which then had to
    hand off to the tray - a fragile extra hop. It should have launched wifitray.exe
    directly. (This is why every log showed that "hand off to wifitray.exe" line.)

 2. My u51 self-heal rewrote the autostart entry but WITHOUT QUOTES. Your install
    path has a space in it ("...\WiFi Wizard\..."), and Windows can't launch an
    unquoted path with a space at logon. So after u51 deleted the old (working)
    entry and wrote the new unquoted one, the next boot launched nothing. That was
    my error - I removed the one thing that worked and replaced it with a broken
    entry. Sorry about that.

 3. wifitray.exe also wasted time pretending to be a Windows service before drawing
    its icon, which is why a manual double-click seemed to do nothing.

WHAT UPDATE 52 DOES
-------------------
 * The installer now launches wifitray.exe DIRECTLY (quoted) after install, so the
   icon appears immediately - no reboot needed.
 * Every autostart entry (set by the installer AND re-checked by the service each
   boot) is now written WITH QUOTES, so Windows launches it correctly at every logon
   despite the space in the path.
 * wifitray.exe goes straight to drawing its icon - no more service-timeout stall.
   A manual double-click now shows it at once.
 * Removed the u51 "single instance" guard that could silently suppress a visible
   icon. A fresh launch always wins now.

Nothing about the (working) connection changed - the kernel driver is the same u50
build that got you online.

HOW TO INSTALL
--------------
1. Run WiFiWizardSetup.exe. The tray icon should appear within a few seconds of the
   install finishing - WITHOUT needing to reboot.
2. Reboot once to confirm it comes back on its own. It should now appear at every
   logon, reliably.

If the icon is ever missing, you can now also just double-click
   C:\Program Files\WiFi Wizard\wifitray.exe
and it will appear immediately. If it still doesn't, send me C:\van\wifisvc.log.

FILES
-----
  WiFiWizardSetup.exe  - installer (run this)
  wifisvc.exe          - background service (build u52)
  wifitray.exe         - tray icon          (build u52 - direct start)
  wlset.sys            - kernel helper + handshake (build u50, unchanged)
  vwifi.sys            - VM-only virtual adapter (not used on the Dell)
  README.txt           - this file
