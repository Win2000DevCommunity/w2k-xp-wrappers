WiFi Wizard - Update 49
=======================
Found the real reason the handshake loops on YOUR router.

WHAT THE u48 LOG PROVED (thank you - the trace lines were decisive)
-------------------------------------------------------------------
  [wlset] NdisSend st=0x00000103   -> msg2 is HANDED to the card
  [wlset] PrSendComplete st=0x00000000 -> msg2 is SENT on the air, successfully

So msg2 leaves the Dell perfectly. The problem is NOT sending, NOT the station
MAC, and NOT the crypto (that math is verified correct end-to-end). The AP simply
REJECTS our msg2 and restarts the handshake (that is the new ANonce + "media
connect" before every msg1).

WHY THE AP REJECTS msg2 (the actual bug)
----------------------------------------
In the WPA2 handshake, msg2 must carry the EXACT security descriptor (the "RSN
information element") that your Wi-Fi card put in its join request - the router
compares the two byte-for-byte and rejects any difference as a downgrade attack.

Our code was sending a FIXED descriptor that says "group cipher = AES/CCMP".
That is correct for a WPA2-ONLY network (your Compaq's test network), which is
why the Compaq works. But Orange / Livebox routers run WPA + WPA2 TOGETHER
(mixed mode), where the group cipher is TKIP, not AES. So on your box the
descriptor we sent ("AES") did not match what the card actually joined with
("TKIP"), the router rejected every msg2, and the handshake looped forever.

THE FIX (update 49)
-------------------
Stop guessing the descriptor. This build asks the card for the EXACT join
descriptor it used (OID_802_11_ASSOCIATION_INFORMATION) and echoes that back in
msg2, byte-for-byte. Now msg2 always matches what your router expects - whether
the network is WPA2-only (AES), mixed WPA/WPA2 (TKIP group), or plain WPA. Your
Compaq is unaffected: it just echoes its own AES descriptor as before.

I also made the frame receiver gather a full-size packet (msg3, which carries the
group key, is bigger than msg1 - this guarantees it isn't truncated on arrival),
and added trace lines so the next log shows the descriptor that was used and every
handshake packet's size.

This is a kernel-driver (wlset.sys) change only; the verified crypto is untouched,
and I re-ran the full end-to-end handshake self-test (WPA2/CCMP and WPA/TKIP,
msg2/msg3/msg4/group key) - all pass.

HOW TO INSTALL
--------------
1. Run WiFiWizardSetup.exe (upgrades in place).
2. Reboot (so the new wlset.sys loads).
3. Connect to your network.

WHAT A GOOD RUN LOOKS LIKE NOW (C:\van\wlset-live.log)
------------------------------------------------------
  [wlset] assoc-IE len=0x... rsn-group=0x02   (0x02 = TKIP group -> mixed mode, as expected on Orange)
  [wlset] eapol_rx ... ki=0x8a                 (msg1)
  [wlset] send_eapol ...                        (msg2 - now with the matching descriptor)
  [wlset] PrReceivePacket EAPOL len=0x...       (msg3 arrives - we never got this before!)
  [wlset] *** 4-WAY HANDSHAKE COMPLETE ***
  [wlset] group key installed

If it still doesn't finish, send me C:\van\wlset-live.log. The "assoc-IE" line and
the per-packet sizes will tell me exactly what your router negotiated and where it
stops - no more guessing.

About the tray icon / "connected" status: it should turn connected once the
handshake actually completes (a real link). If the handshake completes but the icon
still lags, tell me and I'll fix the status read next - but the link has to be real
first.

FILES IN THIS BUNDLE
--------------------
  WiFiWizardSetup.exe  - the full installer (run this)
  wlset.sys            - kernel helper + handshake (build u49 - the fix)
  wifisvc.exe          - background service (unchanged, build u47)
  wifitray.exe         - tray icon          (unchanged, build u47)
  vwifi.sys            - virtual adapter (VM only; not used on the Dell)
  README.txt           - this file
