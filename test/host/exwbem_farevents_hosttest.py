#!/usr/bin/env python3
"""
exwbem_farevents_hosttest.py -- filters for the events of another namespace, as ExWbem.dll
looks after them inside WMI's service (modules/exwbem/exwbem_farevents.c), on the build host.

exwbem_farevents_hostdriver.c has models of the event system, of the clock and of the other
namespaces, and does the module's thread's work step by step. Filters come and go by chance,
namespaces too, and memory fails. After each step of the thread:
  * whoever has a namespace that is there, and a right query, gets each event once, and nobody
    else gets any; the other namespace has been told whose events he takes, and who has made it;
  * nobody asks more often than after 5, 10, 20, 40 and then every 60 seconds, and not later; who
    has been refused asks every 60 seconds;
  * nobody listens for a filter that has gone or is switched off;
and at the end nothing is left, nor after the service has ended is it called once more.

Requires gcc with 32-bit support (gcc-multilib) and its sanitizer runtimes.

Usage:  python3 test/host/exwbem_farevents_hosttest.py [--rounds N] [--seed N]
"""
import argparse
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, LineDriver, build_driver, check, report, temporary_path    # noqa: E402

HOST_FOLDER = os.path.join(ROOT, "test", "host")
MODULE_FOLDER = os.path.join(ROOT, "modules", "exwbem")
SOURCES = [os.path.join(HOST_FOLDER, name) for name in ("exwbem_farevents_hostdriver.c", "exwbem_hostmodel.c")]
NAMES, QUERIES = "abcd", ("one", "two", "bad", "kept")
PAUSES = (5000, 10000, 20000, 40000, 60000)


def test_one_by_one(driver):
    def call(*words):
        return driver.call(*map(str, words))

    check(call("LISTEN", 1, "-", "one") == "1", "an ordinary query is none of this")
    check(call("LISTEN", 1, "a", "one") == "0" and call("THREAD") == "5000", "a namespace that is not there: again in 5 seconds")
    for pause in PAUSES[:-1]:
        check(call("WAIT", pause - 1) == "0" and call("WAIT", 1) == "1", "not before %d ms" % pause)
        following = PAUSES[PAUSES.index(pause) + 1]
        check(call("THREAD") == str(following), "then after %d ms" % following)
    check(call("WAIT", 60000) == "1" and call("THREAD") == "60000", "and every minute from then on")
    call("NAMESPACE", "a", 1)
    check(call("EVENT", "a", "one", 7) == "none" and call("WAIT", 60000) == "1" and call("THREAD") == "never", "it is there now")
    check(call("EVENT", "a", "one", 8) == "1-", "the filter is told")
    check(call("LISTEN", 1, "a", "one") == "0" and call("THREAD") == "never" and call("LISTENERS") == "1\t1", "switched on once more: nothing new")
    call("NAMESPACE", "a", 0)
    check(call("WAIT", 0) == "1" and call("THREAD") == "5000" and call("LISTENERS") == "0\t0", "the namespace goes: again in 5 seconds")
    call("NAMESPACE", "a", 1)
    check(call("LISTEN", 2, "a.", "two", 5) == "0" and call("THREAD") == "5000", "another one, with the computer's name")
    check(call("EVENT", "a", "two", 9) == "25" and call("EVENT", "a", "one", 9) == "none", "it is told at once")
    call("FORGET", 1)
    call("FORGET", 1)
    check(call("EVENT", "a", "two", 9) == "25" and call("THREAD") == "never", "the first one goes")
    call("FORGET", 2)
    check(call("EVENT", "a", "two", 10) == "none", "an event between the filter's end and the thread's work")
    check(call("THREAD") == "never" and call("LISTENERS") == "0\t0" and call("BLOCKS") == "0", "nothing is left")
    check(call("LISTEN", 3, "a", "kept", 1) == "0" and call("THREAD") == "never", "one whose maker may not listen")
    for _ in range(3):
        check(call("WAIT", 0) == "1" and call("THREAD") == "60000" and call("LISTENERS") == "0\t0", "... is refused: again in a minute")
        check(call("WAIT", 59999) == "0" and call("WAIT", 1) == "1" and call("THREAD") == "never", "... and not before")
    call("FORGET", 3)
    check(call("THREAD") == "never" and call("BLOCKS") == "0", "nothing is left of him")


def test_by_chance(driver, chance, rounds):
    def call(*words):
        return driver.call(*map(str, words))

    filters, exists = {}, set()                         # number: [name, query]; those the thread knows of
    known, now, told = {}, 0, 0                         # number: [listens, pause, when it asks again]; listens: or "refused"
    call("NAMESPACE", "a", 0)
    for step in range(rounds):
        for _ in range(chance.randrange(4)):
            number, what = chance.randrange(20), chance.random()
            if what < 0.45 and number not in filters:
                place = [chance.choice(NAMES), chance.choice(("", "", "w+", "x+")) + chance.choice(QUERIES), chance.choice("-123")]
                fails = chance.random() < 0.1
                if fails:
                    call("WITHOUT-MEMORY", chance.randrange(1, 5))
                said = call("LISTEN", number, *place)
                call("BLOCKS")                          # memory is there again
                check(said == ("memory" if fails else "0"), "filter %d is switched on (%s)" % (number, said))
                if said == "0":
                    filters[number] = place
                else:
                    call("FORGET", number)
            elif what < 0.75 and number in filters:
                call("FORGET", number)
                del filters[number]
                known.pop(number, None)
            elif what >= 0.75:
                name = chance.choice(NAMES)
                exists ^= {name}
                call("NAMESPACE", name, int(name in exists))
                if name not in exists:
                    for number, state in known.items():
                        if filters[number][0] == name and state[0] is True:
                            state[0], state[2] = False, None        # the thread will learn of it
        said = call("THREAD")
        for number, (name, query, _) in filters.items():
            state = known.setdefault(number, [False, 0, now])
            if state[0] is True:
                continue
            if state[0]:
                state[:] = [False, PAUSES[4], now + PAUSES[4]]
                continue
            if state[2] is None:                        # it was listening until now: first a pause
                state[1], state[2] = PAUSES[0], now + PAUSES[0]
                continue
            if state[2] > now:
                continue
            if name in exists and not query.endswith("bad"):
                state[0], state[1] = "refused" if query.endswith("kept") else True, 0
            else:
                state[1] = PAUSES[min(PAUSES.index(state[1]) + 1, 4)] if state[1] else PAUSES[0]
                state[2] = now + state[1]
        waits = [state[2] - now for state in known.values() if not state[0]]
        check(said == (str(min(waits)) if waits else "never"), "step %d: the thread waits %s, not %s" % (step, said, min(waits, default="for ever")))
        listening = sum(state[0] is True for state in known.values())
        connected = sum(state[0] is not False for state in known.values())
        check(call("LISTENERS") == "%d\t%d" % (listening, connected), "step %d: %d listen" % (step, listening))
        for name in NAMES:
            for query in QUERIES[:2]:
                right = ["%d%s%s" % (number, filters[number][1][:-len(query)].rstrip("+"), filters[number][2]) for number in sorted(filters)
                         if filters[number][0] == name and filters[number][1].endswith(query) and known[number][0]]
                told += len(right)
                check(call("EVENT", name, query, step) == (",".join(right) or "none"), "step %d: %s are told of %s in %s" % (step, right, query, name))
        passed = chance.choice([0, 1, 250, 4999, 5000, 7000, 30000, 60000])
        call("WAIT", passed)
        now += passed
    check(told > rounds, "enough events: %d" % told)
    for number in list(filters):
        call("FORGET", number)
    check(call("THREAD") == "never" and call("LISTENERS") == "0\t0" and call("BLOCKS") == "0", "nothing is left")


def test_the_end(driver):
    def call(*words):
        return driver.call(*map(str, words))

    call("NAMESPACE", "a", 1)
    call("NAMESPACE", "b", 0)
    for number, name in enumerate("aaabb"):
        call("LISTEN", number, name, "one")
    check(call("THREAD") == "5000" and call("LISTENERS") == "3\t3", "three listen, two wait")
    call("END")
    call("CALLS")
    for number in range(4):
        call("FORGET", number)
    check(call("THREAD") == "never" and int(call("CALLS")) == 1, "one call says that the service ends")
    call("FORGET", 4)
    call("LISTEN", 9, "a", "one")
    check(call("WAIT", 60000) == "1" and call("THREAD") == "never" and call("CALLS") == "0", "and there is no other one")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--rounds", type=int, default=4000)
    parser.add_argument("--seed", type=int, default=2000)
    arguments = parser.parse_args()
    program = temporary_path("exwbem_farevents_hostdriver")
    build_driver(program, SOURCES, include_dirs=(MODULE_FOLDER, HOST_FOLDER), target_32bit=True, libraries=("-lm",),
                 extra_flags=("-fshort-wchar", "-fms-extensions", "-Wno-unused-function", "-Wno-attributes"))
    os.environ["ASAN_OPTIONS"] = "detect_leaks=0"               # what the service's end leaves behind is meant
    driver = LineDriver(program, separator="\t")
    test_one_by_one(driver)
    test_by_chance(driver, random.Random(arguments.seed), arguments.rounds)
    test_the_end(driver)
    driver.process.stdin.close()
    check(driver.process.wait() == 0, "the driver ran to its end (sanitizers silent)")
    return report()


if __name__ == "__main__":
    sys.exit(main())
