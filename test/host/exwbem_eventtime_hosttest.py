#!/usr/bin/env python3
"""
exwbem_eventtime_hosttest.py -- the time ExWbem.dll gives WMI's events
(modules/exwbem/exwbem_eventtime.c, exwbem_eventclasses.c), on the build host, with models of
events and classes (exwbem_eventtime_hostdriver.c).

  * a time is what the clock says, and when it says the same twice, greater by one: no two
    events have the same, and a later one has a greater, unless the clock is set back;
  * one with a time of its own keeps it, and one that has only the property for it gets one;
  * for one event after the other filter gets the same object, as long as no more than seven
    other events come in between;
  * a provider may use one object for all its events: another content is another event, and so
    is the same content for the filter that has had it first;
  * a class that has been changed since is made anew; 64 are kept, those used last;
  * without memory the event goes on as it is, or with a time, and nothing is lost.

Requires gcc with 32-bit support (gcc-multilib) and its sanitizer runtimes.

Usage:  python3 test/host/exwbem_eventtime_hosttest.py [--rounds N] [--seed N]
"""
import argparse
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, LineDriver, build_driver, check, report, temporary_path    # noqa: E402

HOST_FOLDER = os.path.join(ROOT, "test", "host")
MODULE_FOLDER = os.path.join(ROOT, "modules", "exwbem")
SOURCES = [os.path.join(HOST_FOLDER, name) for name in ("exwbem_eventtime_hostdriver.c", "exwbem_hostmodel.c")] + \
          [os.path.join(MODULE_FOLDER, "exwbem_eventtime.c"), os.path.join(MODULE_FOLDER, "exwbem_eventclasses.c")]
EVENTS, REMEMBERED, KEPT = 20, 8, 64
CLASS_NAMES = ["C%d" % number for number in range(12)]


class Model:
    """The driver's events, and what the module has to do with them."""
    def __init__(self, driver):
        self.driver, self.says, self.clock, self.last = driver, {}, 0, -1
        self.recent = []                                # [event, what it said, first filter, object, time], the oldest first

    def call(self, *words):
        return self.driver.call(*map(str, words))

    def set_clock(self, time):
        self.clock = time
        self.call("CLOCK", time)

    def set_event(self, event, *says):
        self.says[event] = says
        self.call("EVENT", event, *says)

    def send(self, filter_number, event):
        """The event goes to a filter; the reply is looked at."""
        serial, time, number = self.call("TIME", filter_number, event).split("\t")
        says = self.says[event]
        check(number == str(says[-1]), "the object says what the event says")
        if says[3] == 0:
            check((serial, time) == ("0", "-"), "an event with a time of its own goes on as it is")
            return
        known = [entry for entry in self.recent if entry[0] == event]
        if known and known[0][1] == says and known[0][2] != filter_number:
            check([serial, time] == known[0][3:], "the same event for another filter: %s at %s, not %s" % (serial, time, known[0][3:]))
            return
        check(int(time) >= self.clock and int(time) > self.last, "%s is later than %s, and not before %s" % (time, self.last, self.clock))
        check(int(time) == self.clock or int(time) == self.last + 1, "%s is now, or directly behind %s" % (time, self.last))
        self.last = int(time)
        entry = [event, says, filter_number, serial, time]
        if known:
            self.recent[self.recent.index(known[0])] = entry
        else:
            self.recent.append(entry)


def test_times(model):
    model.set_event(0, "A", "n", 2, 1, 1)
    for time in (5, 9, 30, 99999, 2 ** 32 - 1, 2 ** 32, 2 ** 32 * 10 - 1, 134115732941093750, 2 ** 63 - 1, 2 ** 63, 18446744073709551000):
        model.set_clock(time)
        for _ in range(12):                                     # always the same filter: new events
            model.send(1, 0)
    model.last = -1
    model.recent.clear()


def test_by_chance(model, chance, rounds):
    now = 134000000000000000                                    # less than before: the clock is set back
    model.set_clock(now)
    for event in range(EVENTS):
        model.set_event(event, chance.choice(CLASS_NAMES), chance.choice(["n", "m", "-"]), 3, 1, event)
    for _ in range(rounds):
        event, what = chance.randrange(EVENTS), chance.random()
        if what < 0.5:                                          # one object for all events of a provider
            class_name, namespace, count, version, _ = model.says[event]
            if chance.random() < 0.2:
                version = chance.choice([0, 1, 2, 3, 9])        # somebody has changed the class
            model.set_event(event, class_name, namespace, count, version, chance.randrange(1000))
        if chance.random() < 0.5:
            now += chance.choice([1, 2, 156250])
            model.set_clock(now)
        for filter_number in range(chance.randrange(1, 5)):
            model.send(filter_number, event)
            # Of eight remembered events the one goes whose place is next, not the oldest: the
            # test does not count on events that may have gone.
            while len(model.recent) > REMEMBERED // 2:
                oldest = model.recent.pop(0)
                if oldest[0] == event:
                    model.recent.append(oldest)
                    break


def test_kept_classes(model):
    before = int(model.call("MADE"))
    for round_number in range(3):
        for number in range(KEPT):
            model.set_event(0, "K%d" % number, "n", 3, 1, round_number)
            model.call("TIME", 1, 0)
    check(int(model.call("MADE")) == before + KEPT, "as many classes as are kept are made once")
    model.set_event(0, "K%d" % KEPT, "n", 3, 1, 9)
    model.call("TIME", 1, 0)
    model.set_event(0, "K1", "n", 3, 1, 9)
    model.call("TIME", 1, 0)
    check(int(model.call("MADE")) == before + KEPT + 1, "one more: the one that has not been used for the longest time goes")
    model.set_event(0, "K0", "n", 3, 1, 9)
    model.call("TIME", 1, 0)
    check(int(model.call("MADE")) == before + KEPT + 2, "... and is made anew")
    alive, _ = map(int, model.call("ALIVE").split("\t"))
    check(alive <= KEPT + 2 * REMEMBERED, "no more objects than are kept: %d" % alive)


def test_without_memory(model):
    model.set_clock(2 ** 62)
    for number in range(400):
        model.call("WITHOUT-MEMORY", number % 9 + 1)
        model.set_event(1, "W%d" % (number // 9 % 3), "n", 3, number % 2 + 1, number)
        serial, time, said = model.call("TIME", 1, 1).split("\t")
        check(said == str(number) and (serial == "0") == (time == "-"), "the event goes on, with a time or as it is")
        alive, blocks = map(int, model.call("ALIVE").split("\t"))
        check(alive <= KEPT + 2 * REMEMBERED and blocks <= alive + 3 * KEPT, "nothing more is kept than otherwise: %d, %d" % (alive, blocks))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--rounds", type=int, default=6000)
    parser.add_argument("--seed", type=int, default=2000)
    arguments = parser.parse_args()
    program = temporary_path("exwbem_eventtime_hostdriver")
    build_driver(program, SOURCES, include_dirs=(MODULE_FOLDER, HOST_FOLDER), target_32bit=True, libraries=("-lm",),
                 extra_flags=("-fshort-wchar", "-fms-extensions", "-Wno-unused-function", "-Wno-attributes"))
    os.environ["ASAN_OPTIONS"] = "detect_leaks=0"               # the module keeps classes and the last events; ALIVE counts them
    driver = LineDriver(program, separator="\t")
    model = Model(driver)
    test_times(model)
    test_by_chance(model, random.Random(arguments.seed), arguments.rounds)
    test_kept_classes(model)
    test_without_memory(model)
    driver.process.stdin.close()
    check(driver.process.wait() == 0, "the driver ran to its end (sanitizers silent)")
    return report()


if __name__ == "__main__":
    sys.exit(main())
