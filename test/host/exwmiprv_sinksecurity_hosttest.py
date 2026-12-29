#!/usr/bin/env python3
"""
exwmiprv_sinksecurity_hosttest.py -- who may get the events of a provider's sink
(modules/exwmiprv/exwmiprv_sinksecurity.c), on the build host, with models of events and of
the service's sink (exwmiprv_sinksecurity_hostdriver.c).

  * a sink takes a descriptor in one piece, with an owner and a group, of the length that is
    said, and nothing: no bytes at that; anything else is refused and changes nothing;
  * without a descriptor the service gets the events themselves, with one new events that have
    it, in their order, and the provider's stay as they are;
  * one that is changed while events are on their way does not change those;
  * without memory a protected event goes to nobody, never without its descriptor, and nothing
    is lost.

Requires gcc with 32-bit support (gcc-multilib) and its sanitizer runtimes.

Usage:  python3 test/host/exwmiprv_sinksecurity_hosttest.py [--rounds N] [--seed N]
"""
import argparse
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, LineDriver, build_driver, check, report, temporary_path    # noqa: E402

HOST_FOLDER = os.path.join(ROOT, "test", "host")
MODULE_FOLDER = os.path.join(ROOT, "modules", "exwmiprv")
SOURCES = [os.path.join(HOST_FOLDER, name) for name in ("exwmiprv_sinksecurity_hostdriver.c", "exwbem_hostmodel.c")] + \
          [os.path.join(MODULE_FOLDER, "exwmiprv_sinksecurity.c")]
SUCCESS, INVALID_PARAMETER, OUT_OF_MEMORY, E_OUTOFMEMORY = "00000000", "80041008", "80041006", "8007000E"
SELF_RELATIVE = 0x8004


def descriptor(extra=b"", revision=1, control=SELF_RELATIVE, owner=20, group=None):
    """A head, any bytes and the group's identity at the end."""
    group = 20 + 12 + len(extra) if group is None else group
    return struct.pack("<BBHIIII", revision, 0, control, owner, group, 0, 0) + bytes(12) + extra + bytes(12)


class Sink:
    def __init__(self, driver):
        self.driver, self.now, self.meanwhile = driver, None, False

    def set(self, content, length=None, command="SET"):
        length = len(content or b"") if length is None else length
        return self.driver.call(command, str(length), content.hex() if content else "-")

    def give(self, events):
        return self.driver.call("GIVE", ",".join(map(str, events))).split(" ")

    def expected(self, events):
        return ["%d:%s" % (event, self.now.hex() if self.now else "-") for event in events]


def test_wrong_ones(sink):
    sink.now = descriptor(b"before")
    check(sink.set(sink.now) == SUCCESS, "a descriptor")
    good = descriptor(b"another")
    for what, content, length in (("a negative length", good, -1), ("a length without bytes", None, 20), ("bytes without a length", good, 0),
                                  ("one byte more", good + b"x", len(good) + 1), ("another revision", descriptor(revision=2), None),
                                  ("one in several pieces", descriptor(control=4), None), ("no owner", descriptor(owner=0), None),
                                  ("no group", descriptor(group=0) + bytes(1), None), ("a wrong length", good, len(good) - 1)):
        check(sink.set(content, length) == INVALID_PARAMETER, "%s is refused" % what)
        check(sink.give([1]) == [SUCCESS] + sink.expected([1]), "%s changes nothing" % what)
    check(sink.set(None) == SUCCESS, "it is taken back")
    sink.now = None
    check(sink.give([1, 2]) == [SUCCESS] + sink.expected([1, 2]), "the events themselves")


def test_by_chance(sink, chance, rounds):
    protected = 0
    for _ in range(rounds):
        what = chance.random()
        events = [chance.randrange(1, 10) for _ in range(chance.randrange(1, 9))]
        if what < 0.3:
            sink.now = descriptor(chance.randbytes(chance.randrange(200))) if chance.random() < 0.7 else None
            check(sink.set(sink.now) == SUCCESS, "another descriptor, or none")
        elif what < 0.4:                                        # one of them is not there
            events[chance.randrange(len(events))] = 0
            said = sink.give(events)
            check(said == ([INVALID_PARAMETER, "nothing"] if sink.now else [SUCCESS] + sink.expected(events)), "an event that is none: %s" % said)
            continue
        elif what < 0.45:
            check(sink.give([])[0] == INVALID_PARAMETER, "no events")
            continue
        elif what < 0.6:
            following = descriptor(chance.randbytes(20)) if chance.random() < 0.6 else None
            sink.set(following, command="SET-MEANWHILE")
            check(sink.give(events) == [SUCCESS] + sink.expected(events), "a change meanwhile is for the next ones")
            sink.now = following
        protected += sink.now is not None
        check(sink.give(events) == [SUCCESS] + sink.expected(events), "each event with the descriptor there is now")
    check(rounds // 4 < protected < rounds, "both kinds: %d of %d protected" % (protected, rounds))


def test_without_memory(sink):
    for events in ([1], [1, 2, 3], [4, 5, 6, 7, 8, 9, 1, 2]):
        sink.now = descriptor(b"for some only")
        check(sink.set(sink.now) == SUCCESS, "a descriptor")
        before, number, failed = sink.driver.call("ALIVE"), 0, True
        while failed:
            number += 1
            sink.driver.call("WITHOUT-MEMORY", str(number))
            said = sink.give(events)
            failed = said[0] != SUCCESS
            check(said == ([said[0], "nothing"] if failed else [SUCCESS] + sink.expected(events)), "protected, or nobody has it: %s" % said)
            check(not failed or said[0] in (OUT_OF_MEMORY, E_OUTOFMEMORY), "the reason: %s" % said[0])
            check(sink.driver.call("ALIVE") == before, "nothing is left")
        check(number == 2 + 2 * len(events), "every request has failed once: %d" % number)
        sink.driver.call("WITHOUT-MEMORY", "1")
        check(sink.set(descriptor(b"another")) == OUT_OF_MEMORY, "no memory for another one")
        sink.driver.call("WITHOUT-MEMORY", "0")
        check(sink.give(events) == [SUCCESS] + sink.expected(events), "the one before is still there")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--rounds", type=int, default=4000)
    parser.add_argument("--seed", type=int, default=2000)
    arguments = parser.parse_args()
    program = temporary_path("exwmiprv_sinksecurity_hostdriver")
    build_driver(program, SOURCES, include_dirs=(MODULE_FOLDER, os.path.join(ROOT, "modules", "exwbem"), HOST_FOLDER), target_32bit=True,
                 libraries=("-lm",), extra_flags=("-fshort-wchar", "-fms-extensions", "-Wno-unused-function", "-Wno-attributes"))
    driver = LineDriver(program)
    sink = Sink(driver)
    test_wrong_ones(sink)
    test_by_chance(sink, random.Random(arguments.seed), arguments.rounds)
    test_without_memory(sink)
    driver.process.stdin.close()
    check(driver.process.wait() == 0, "everything has been given back (sanitizers silent)")
    return report()


if __name__ == "__main__":
    sys.exit(main())
