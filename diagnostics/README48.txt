WiFi Wizard - Update 48
=======================
Real progress, and the next specific bug the logs pinpointed.

WHAT UPDATE 47 FIXED (confirmed by your logs)
---------------------------------------------
The Dell now ACCEPTS the network name:   "svc SSID-set OK (36-byte NDIS_802_11_SSID)"
The card associates and the WPA2 4-way handshake actually STARTS (it never did
before). So update 47 was correct and is kept.

WHAT IS STILL WRONG (from wlset-live.log)
-----------------------------------------
The 4-way handshake starts but never finishes - it loops: the AP sends msg1, we
send msg2, and the AP just sends msg1 again, forever. Two details in the log
explain why:

  * Every msg1 carries a BRAND-NEW ANonce, and each one is preceded by a fresh
    "media connect". The AP keeps RESTARTING the handshake.
  * We armed the handshake with the AP address we saw while SCANNING
    (ec:55:1c:cc:b3:70). Orange/Livebox routers broadcast several radios (BSSIDs)
    under one Wi-Fi name and "band-steer" clients between them. The radio you
    actually associate to can be a DIFFERENT address than the one you scanned.

If those differ, every msg2 we send is addressed to - and cryptographically keyed
for - the WRONG radio. The radio you're really on never gets a valid msg2, times
out, and restarts the handshake. That is the loop.

THE FIX (update 48)
-------------------
The very first handshake packet (msg1) the AP sends us contains, right in its
header, the two addresses that matter: the radio's real address, and the address
that radio is using to talk to us. This build reads those two addresses straight
off that packet and uses THEM for the handshake - instead of trusting the address
we scanned earlier. So msg2 is now always sent to, and keyed for, the exact radio
on the other end. On your Compaq (one radio, one address) this changes nothing;
it only helps the multi-radio Dell case.

I also added a trace line that records whether each msg2 actually made it onto the
air, so if anything is still off, the next log will say so precisely.

This is a kernel-driver (wlset.sys) change only. The service, tray and wizard are
exactly as in update 47.

HOW TO INSTALL
--------------
1. Run WiFiWizardSetup.exe (upgrades in place).
2. Reboot (so the new wlset.sys loads).
3. Connect to your network.

WHAT A GOOD RUN LOOKS LIKE NOW (in C:\van\wlset-live.log)
---------------------------------------------------------
  [wlset] MAC adopt from rx: sta=... ap=...        (adopting the real radio)
  [wlset] NdisSend st=0x00000000 (or 0x00000103)   (msg2 really went out)
  [wlset] *** 4-WAY HANDSHAKE COMPLETE ***          (the goal)
  [wlset] group key installed

If you still can't reach the internet, please send:
  C:\van\wlset-live.log   and   C:\van\wifisvc.log
The new trace lines will show exactly where it stops.

ABOUT THE "CONNECTED" ICON / STATUS
-----------------------------------
The tray icon and the window still show "not connected" because, until the
handshake actually completes, the card is NOT truly connected - there's no real
link yet (that's also why google wouldn't load). Once the handshake completes with
this fix, the link is real and the status should follow. If the handshake completes
but the icon still doesn't update, tell me and I'll fix the status read next - but
the connection has to be real first; I won't fake the icon.

FILES IN THIS BUNDLE
--------------------
  WiFiWizardSetup.exe  - the full installer (run this)
  wlset.sys            - kernel helper + handshake (build u48 - the fix)
  wifisvc.exe          - background service (unchanged, build u47)
  wifitray.exe         - tray icon          (unchanged, build u47)
  vwifi.sys            - virtual adapter (VM only; not used on the Dell)
  README.txt           - this file
