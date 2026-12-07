WiFi Wizard - Update 50
=======================
Self-correcting handshake + the end of the retry storm.

WHERE WE ARE (from your u49 log)
--------------------------------
Good news confirmed again: msg2 is built and SENT successfully every time
(NdisSend + PrSendComplete both succeed), and the larger receive path now works.
But the router still answers only msg1, with a FRESH key each round and a fresh
"media connect" before each one. That exact pattern - a full re-association after
every msg2, never a repeat of the same msg1 - is what a router does when it
REJECTS msg2 as a protocol mismatch, not a password/crypto error. In WPA2 that
means msg2's security descriptor (RSN IE) doesn't byte-match what your card used
to join. The most common reason on an Orange/Livebox is mixed WPA+WPA2 mode,
where the group cipher is TKIP, not AES.

u49 tried to fix this by reading the card's own descriptor, but on your Dell that
read apparently didn't give us a usable value, and the one diagnostic line that
would have told me scrolled off the top of the log because the loop ran hundreds
of times. So this build stops guessing and stops relying on a single read.

WHAT UPDATE 50 DOES
-------------------
1. SELF-CORRECTING msg2. Instead of sending one fixed descriptor, the driver now
   CYCLES through the three possibilities on successive handshake attempts:
     - the exact descriptor read back from the card (when available),
     - WPA2-only (group cipher AES/CCMP),
     - mixed WPA/WPA2 (group cipher TKIP).
   The router restarts the handshake on every reject anyway, so within a few of
   its own retries we send the one it accepts - and the handshake proceeds. This
   works whether your network is WPA2-only or mixed, without me having to know in
   advance.

2. NO MORE ENDLESS LOOP. If none of the variants is accepted after a bounded
   number of tries, the driver stops answering instead of looping forever. That
   ends the connect/disconnect flicker you saw, and - importantly - keeps the
   diagnostic lines in the log instead of letting the storm bury them.

This is a kernel-driver (wlset.sys) change only. I re-ran the full end-to-end
handshake self-test (WPA2/CCMP and WPA/TKIP) - all pass.

ABOUT THE FLICKERING / "MANY PROGRAMS AT ONCE"
----------------------------------------------
You're right that the service, the tray and the wizard each poll the card, and
that's what makes the tray icon and balloons flicker. BUT that is not what breaks
the handshake: during the whole handshake loop there are zero commands from any of
those programs and the handshake's own random number never changes, so nothing is
interfering mid-handshake. The flicker is a real but SEPARATE annoyance. Once the
link actually completes, I'll consolidate control into the single background
service (exactly how Windows XP does it - one owner, the UI only asks it) so the
status stops flickering. First we get you online.

HOW TO INSTALL
--------------
1. Run WiFiWizardSetup.exe (upgrades in place).
2. Reboot.
3. Connect to your network and give it ~10-15 seconds.

WHAT TO LOOK FOR (C:\van\wlset-live.log)
----------------------------------------
  [wlset] assoc-IE len=0x.. rsn-group=0x02      (0x02=TKIP => mixed mode, 0x04=AES => WPA2-only)
  [wlset] msg2 IE = CCMP-group (WPA2-only)       )
  [wlset] msg2 IE = TKIP-group (mixed WPA/WPA2)  ) <- it cycles these
  [wlset] *** 4-WAY HANDSHAKE COMPLETE ***        <- success
  [wlset] group key installed

If it still doesn't finish, the log will now be SHORT and readable (no more storm).
Send me C:\van\wlset-live.log - the "assoc-IE" line and which "msg2 IE" variants
were tried will tell me exactly what your router wants, with certainty.

FILES
-----
  WiFiWizardSetup.exe  - installer (run this)
  wlset.sys            - kernel helper + handshake (build u50)
  wifisvc.exe          - service (unchanged, u47)
  wifitray.exe         - tray    (unchanged, u47)
  vwifi.sys            - VM-only virtual adapter (not used on the Dell)
  README.txt           - this file
