WiFi Wizard - Update 51
=======================
Connection confirmed working (u50). This update fixes the tray icon after reboot.

WHAT THE u50 LOG SHOWED ABOUT THE TRAY
--------------------------------------
The tray icon was being started the long way round: your logon autostart entry
still pointed at wifisvc.exe (a leftover name from an older build). At logon that
launched the background-service binary as a plain program, which then had to go
spawn wifitray.exe itself. That extra hop worked some boots and missed others -
which is exactly the "appears sometimes, not after a second restart" behaviour.

THE FIX
-------
1. SELF-HEALING AUTOSTART. The background service runs as the system account at
   every boot, before you log in. It now rewrites the autostart entry to launch
   the tray DIRECTLY (wifitray.exe) and removes the old leftover entry. So from now
   on, every logon starts the tray straight away - no fragile middle step. It fixes
   itself even on this machine where an old entry lingered.

2. SINGLE TRAY ICON. The tray now refuses to start a second copy of itself, so
   during the switch-over you can't end up with two icons (or two fighting for the
   same slot).

This is the "one owner" design you asked about: the service owns the radio and the
startup; the tray is just the icon. Nothing about the (now working) connection or
the handshake changed - the kernel driver is the same build that connected you.

HOW TO INSTALL
--------------
1. Run WiFiWizardSetup.exe (upgrades in place).
2. Reboot. The service heals the autostart entry during this boot, so the tray
   should already come up at this logon - and reliably on every reboot after.

If you want to confirm it took, C:\van\wifisvc.log will show once per boot:
   heal_run_key: HKLM Run 'WiFiWizardTray' -> wifitray.exe

If the icon is ever still missing right after logon, give it a few seconds (it
retries until the taskbar is ready). If it stays missing, send me C:\van\wifisvc.log.

FILES
-----
  WiFiWizardSetup.exe  - installer (run this)
  wifisvc.exe          - background service (build u51 - self-heals autostart)
  wifitray.exe         - tray icon          (build u51 - single instance)
  wlset.sys            - kernel helper + handshake (build u50 - unchanged, the one that connected you)
  vwifi.sys            - VM-only virtual adapter (not used on the Dell)
  README.txt           - this file
