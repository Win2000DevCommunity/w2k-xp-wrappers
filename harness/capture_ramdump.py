# capture_ramdump.py -- GDB script (run via: gdb -q -batch -x this)
#
# PURPOSE
#   Freeze the guest at the exact failure point of Office 2010 error 25004 -- OSPPSVC.EXE's
#   proof-of-purchase validator running with an EMPTY product-config collection -- and save all
#   physical RAM to disk, so the engine's in-memory state can be examined offline.
#
# THE QUESTION THIS ANSWERS
#   The pkeyconfig license (715 831 bytes) IS parsed by the engine (twice), but its embedded
#   <tm:infoBin name="pkeyConfigData"> payload -- the 535 KB XML that defines the key groups the
#   validator looks up -- is never passed through MultiByteToWideChar. Was it ever base64-decoded
#   into memory? The decoded payload contains plaintext such as "pkc:KeyRange" that the base64
#   form cannot contain, so a content search of the frozen RAM settles it:
#     * decoded text present  -> the payload was decoded; the failure is after decoding
#                                (parse / acceptance of its contents);
#     * decoded text absent   -> the payload was never decoded; the failure is before decoding
#                                (license signature/acceptance, or the decode itself).
#
# OUTPUTS
#   /tmp/claude-0/ram_at_validator.bin       1 GiB physical RAM image (frozen at the validator)
#   /tmp/claude-0/ram_at_validator.meta      osppsvc CR3 + validator 'this' (for offline mapping)

import sys
sys.path.insert(0, "/home/claude/vm")
from gdbtrace_common import *

RAM_IMAGE_PATH = "/tmp/claude-0/ram_at_validator.bin"
METADATA_PATH  = "/tmp/claude-0/ram_at_validator.meta"

gdb.execute("set pagination off")
gdb.execute("set confirm off")
gdb.execute("target remote :1234")
emit("CONNECTED\n")

osppsvc_cr3 = wait_for_osppsvc_to_load_osppobjs()
if not osppsvc_cr3:
    emit("osppsvc never loaded OSPPOBJS in the window; ending\n")
    gdb.execute("detach"); gdb.execute("quit")
emit("osppsvc identified: cr3=0x%x -- waiting for the proof-of-purchase validator\n" % osppsvc_cr3)

gdb.execute("hbreak *0x%x" % POP_VALIDATOR)
reached = False
for _ in range(64):
    gdb.execute("continue")
    if register("pc") == POP_VALIDATOR and register("cr3") == osppsvc_cr3:
        reached = True
        break

if reached:
    validator_this = register("ecx")
    collection     = read_u32(validator_this + 0x48)
    emit(">>> PoP VALIDATOR reached: this=0x%x [this+0x48]=0x%x count[this+0x58]=0x%x\n" % (
        validator_this, collection, read_u32(validator_this + 0x58)))
    with open(METADATA_PATH, "w") as metadata:
        metadata.write("osppsvc_cr3=0x%x\nvalidator_this=0x%x\ncollection=0x%x\n" % (
            osppsvc_cr3, validator_this, collection))
    emit("saving physical RAM (guest halted at the validator) -> %s ...\n" % RAM_IMAGE_PATH)
    reply = qmp_save_physical_memory(RAM_IMAGE_PATH)
    emit("pmemsave reply: %s\n" % reply)
else:
    emit("validator not reached in osppsvc within the window\n")

try:
    gdb.execute("delete")
    gdb.execute("detach")
except Exception:
    pass
emit("RAMDUMP capture complete\n")
gdb.execute("quit")
