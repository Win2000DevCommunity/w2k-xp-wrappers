WiFi Wizard - Update 54
=======================
Why it stopped connecting - and how this makes it stick.

WHAT YOUR u53 LOG ACTUALLY SHOWED (I was chasing the wrong thing before)
------------------------------------------------------------------------
The scan wasn't the problem this time - there was no scan during the handshake,
and it still failed. The real signal: the router kept RESENDING THE SAME msg1 and
ignoring our reply. That exact pattern means the router rejected our reply for a
BAD KEY (wrong password) - not a cipher/IE problem. Every variant failed because
the KEY was wrong, not the method.

And the service log shows why: it auto-connected using a saved password that is
wrong or incomplete (an earlier attempt saved a half-typed passphrase). The card
then shows "associated" even though the real security handshake failed - a FAKE
connected state. Because the card looked connected, the wizard "adopted" it instead
of letting you type the real password - so your correct password never got used.
That's the connect/disconnect-with-no-internet loop.

(This is the same "programs fighting over the card" family of problem you spotted.)

THE FIX
-------
When the security handshake fails, the driver now DROPS the association instead of
sitting in a fake "connected" state. So the card honestly reports "not connected,"
which means:
  * the tray stops flapping - it shows not-connected instead of fake-connected,
  * the wizard no longer "adopts" a dead connection, so it lets you actually type
    your password and connect for real,
  * once you connect for real, your correct password is saved, and from then on it
    auto-connects at startup on its own.
A correct password connects in about a second and never hits this path - the drop
only happens when the key is genuinely wrong.

WHAT TO DO AFTER INSTALLING (one-time, ~1 minute)
-------------------------------------------------
1. Run WiFiWizardSetup.exe, then reboot.
2. At first the Wi-Fi will show NOT connected (that's correct now - the old saved
   password was wrong). Wait ~15 seconds for it to settle on not-connected.
3. Open the wireless wizard, click ORANGE_B5C7, and type the FULL password
   carefully - all characters - then connect. Give it a few seconds.
4. It should connect for real (internet + DNS working). From now on it will
   reconnect by itself at every startup - you won't need to retype it.

If it still won't connect after you type the full password, the password itself may
not be what the router expects - double-check it on another device, then send me
C:\van\wlset-live.log. A good run shows:
   [wlset] *** 4-WAY HANDSHAKE COMPLETE ***
   [wlset] group key installed
A wrong-key run now shows:
   [wlset] *** handshake FAILED (bad key?) -> DISASSOCIATE ... ***

FILES
-----
  WiFiWizardSetup.exe  - installer (run this)
  wlset.sys            - kernel helper + handshake (build u54 - the fix)
  wifisvc.exe          - background service (build u52, unchanged)
  wifitray.exe         - tray icon          (build u52, unchanged)
  vwifi.sys            - VM-only virtual adapter (not used on the Dell)
  README.txt           - this file
