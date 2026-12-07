WiFi Wizard - Update 56
=======================
Keeps the "Connected" status after you open Advanced settings.

THE SYMPTOM
-----------
In the wireless window, the left-pane links reopen the window when you come back:
 - "Change the order of preferred networks" -> came back still showing Connected. OK.
 - "Change advanced settings"                -> came back showing NOT connected, even
                                                though you were still connected.

WHY (traced in the code + your logs)
------------------------------------
To avoid the list flickering every second, the wizard remembers the exact list row it
last marked "Connected" and skips re-marking the same one. When you close a left-pane
dialog, the window is rebuilt from scratch and Windows often hands the new connected
row the SAME memory address the old one had. The Preferred-networks dialog has a list
of its own, and visiting it happened to clear that "last marked" memory - so the badge
got re-applied on return. The Advanced dialog has no list, so the memory was never
cleared; the rebuilt row looked identical to the remembered one, and the badge was
skipped. Hence: Connected after Preferred, blank after Advanced.

THE FIX
-------
The wizard now ties that "last marked row" memory to the specific window. The moment
the window is reopened (a new window), it forgets the old row and re-applies the
Connected badge from scratch - exactly how XP re-reads the connection on every list
refresh. So the status now survives returning from EITHER left-pane link. The once-a-
second anti-flicker behaviour while the window is open is unchanged.

Only the wizard program (ChooseWirelessNetwork.exe) changed. The connection, the
no-BSOD fix, the service and tray are all exactly as they were.

INSTALL
-------
1. Run WiFiWizardSetup.exe (upgrades in place; no reboot needed for this one, though a
   reboot doesn't hurt).
2. Open the wireless window, click "Change advanced settings", close it -> the network
   should still show "Connected".

FILES
-----
  WiFiWizardSetup.exe          - installer (run this)
  ChooseWirelessNetwork.exe    - the wizard (build u56 - the fix) [inside the installer]
  (wlset.sys u55, wifisvc/wifitray u52 unchanged, included in the installer)
  README.txt                   - this file
