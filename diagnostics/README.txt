WiFi Wizard - Update 57
=======================
Two fixes, both the same "two programs out of step" class you've been pointing at:
 1. Disconnect now works on the FIRST click (no more pressing it 2-3 times).
 2. The window now updates to "Connected" on its own when the link comes up while the
    window is already open (e.g. it auto-connects from a saved profile) - no need to
    close/reopen or bounce a left-pane link anymore.

(Confirmed working and left untouched: the connection itself, internet/DNS, no-BSOD,
 the service, the tray, and the Advanced-settings status fix from update 56.)


FIX 1 - "Disconnect takes 3 tries"
-----------------------------------
SYMPTOM: Click Disconnect and nothing happens; you press it again, again, and only the
         ~3rd press actually disconnects.

WHY (traced in wzx.c + your logs): When you press Disconnect, the dialog sends a request
carrying a DISCONNECT marker (control bits 0x600 - a marker that NEVER appears on a plain
Connect). The shim only acted on that marker IF, at that exact instant, its OWN cached
"am I connected?" flag was 1. But that flag is refreshed on a background poll, and for a
single poll it can momentarily read 0 (the card is off-channel doing a scan). If your
click landed during that blink, the Disconnect was silently dropped - so you pressed again
until a press happened to land outside the blink. Classic two-things-out-of-step.

THE FIX: The DISCONNECT marker is now trusted on its own. The marker is disconnect-only,
and a real Disconnect also addresses "past the end of the list" (a shape a Connect never
has), so there is no ambiguity - the wizard disassociates immediately, regardless of what
the cached flag happens to say that instant. Disassociating an already-down card is
harmless, so the worst case is a no-op, never a wrong connect. First click now works.

(The service still sees the "user disconnected on purpose" marker file and will NOT
auto-rejoin behind your back until you connect again or reboot - unchanged.)


FIX 2 - "Status doesn't update when it connects while the window is open"
-------------------------------------------------------------------------
SYMPTOM: Open the wireless window BEFORE it's connected. It then auto-connects from the
         saved profile - but the window keeps showing the old/not-connected status. You
         have to close and reopen it, or click a left-pane link and come back, to see
         "Connected".

WHY: A connection started from the saved profile is made by the background service, with
NO "connecting..." dialog. The window only finalized "Connected" in two places: when it
first opens, and through that connecting dialog. A link that came up quietly in the
background while the window just sat there was never noticed - so the row stayed as it was
until something rebuilt the window.

THE FIX: The wizard now does what XP's wireless service does - it watches the card's real
link state continuously and, the moment the association changes, pushes that straight into
the open window: it runs the SAME "finalize Connected" path the connecting dialog uses
(which also makes the Disconnect button appear) and paints the row. If the link later
drops, the window stops showing Connected on its own too. It uses the stable "media
connected" signal (not the flicker-prone SSID read) and requires two readings before
dropping the badge, so nothing blinks.

Net effect: whether a link comes up via the dialog, via the saved-profile auto-connect, or
drops, the open window reflects it within ~1 second without you touching anything.


INSTALL
-------
1. Run WiFiWizardSetup.exe (upgrades in place; no reboot needed for these two fixes).
2. Test disconnect: connect, then press Disconnect once -> it should drop immediately.
3. Test live status: with the window CLOSED, let it disconnect; open the window while it's
   not connected; wait for it to auto-connect -> the row should flip to "Connected" by
   itself within about a second, and the Disconnect button should appear.

FILES
-----
  WiFiWizardSetup.exe          - installer (run this)
  changed inside it:
    ChooseWirelessNetwork.exe  - the wizard/watcher       (build u57)
    wzx.dll                    - the WZC compatibility shim (build u57)
  unchanged, included:
    wlset.sys (u55), wifisvc.exe / wifitray.exe (u52)
  README.txt                   - this file
