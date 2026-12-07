WiFi Wizard - Update 53
=======================
The tray icon fix (u52) stays. This fixes why the connection broke again.

YOU WERE RIGHT ABOUT THE CAUSE
------------------------------
You said the trouble is several programs touching the Wi-Fi card at the same
time. That is exactly it, and your u52 log proved it.

In update 50 (the one that connected you), the handshake with your router ran
without interruption, so it finished. Nothing about that handshake code has
changed since - u53 uses the very same driver logic. But in u52 your log shows a
background "scan for networks" command arriving in the MIDDLE of the handshake
(right after the network is set, before the connection is confirmed). A scan makes
the card briefly jump off the router's channel to look at others - so the router's
handshake replies are lost, and every attempt looks like it failed. That is the
connect/disconnect loop with no real internet you saw.

It worked in u50 purely because the timing happened to keep that scan out of the
handshake window. A small unrelated change later shifted the timing, the scan
landed inside the window, and it broke. That fragility is the real bug.

THE FIX (the clean, "one owner" solution)
------------------------------------------
Rather than chase timing between programs, the kernel driver - the ONE thing that
actually owns the radio - now simply REFUSES to scan while a handshake is in
progress. Any program can ask; the driver quietly holds the scan until the
connection is established (a second or two), then lets scanning resume. Now it does
not matter how many programs are running or how their timing lines up - the
handshake can never be knocked off its channel. This also steadies the tray icon:
the link stops flapping, so the icon stops flipping between connected and not.

About your idea (tray as a DLL / in the control panel instead of its own program):
that's a reasonable instinct, and it's a sound way to structure it. But it wouldn't
by itself fix this - a DLL polling the card would collide with the handshake just
the same. The collision had to be solved at the driver, which is what this does. I
kept the icon exactly as it is in u52 (which you confirmed now appears).

Only the kernel driver (wlset.sys) changed from u52. The verified handshake crypto
is untouched, and I re-ran the full self-test - all pass.

HOW TO INSTALL
--------------
1. Run WiFiWizardSetup.exe (upgrades in place).
2. Reboot.
3. Give it a few seconds to connect. The tray icon should settle on "connected"
   and stay there, and the internet should work (DNS included).

In C:\van\wlset-live.log a good run now shows, during the handshake:
   [wlset] scan suppressed (handshake in progress)   (one or more times)
   [wlset] *** 4-WAY HANDSHAKE COMPLETE ***
   [wlset] group key installed
...and no more endless "msg2 IE = ..." retry list.

If anything is still off, send me C:\van\wlset-live.log and C:\van\wifisvc.log.

FILES
-----
  WiFiWizardSetup.exe  - installer (run this)
  wlset.sys            - kernel helper + handshake (build u53 - the fix)
  wifisvc.exe          - background service (build u52, unchanged)
  wifitray.exe         - tray icon          (build u52, unchanged - appears correctly)
  vwifi.sys            - VM-only virtual adapter (not used on the Dell)
  README.txt           - this file
