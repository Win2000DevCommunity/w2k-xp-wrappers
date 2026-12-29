#!/usr/bin/env python3
"""
exwbem_eventsystem_hosttest.py -- what ExWbem.dll adds to WMI's event system
(modules/exwbem/exwbem_eventsystem.c), on the build host.

The module gets in between two modules of Windows 2000's; exwbem_eventsystem_hostdriver.c has a
model of them that calls its own parts as they do, through their imports and tables. Queries and
objects of chance come from exwbem_query_hosttest.py, and what is an answer says that file's own
word of Windows XP's rules:
  * a filter gives a query the parser understands, the same as text and taken apart, and of the
    events that meet it those go on that meet the query with LIKE;
  * a query without LIKE stays as it is, and so do its events;
  * events that are counted (GROUP) keep what stands behind the condition;
  * a query Windows XP refuses is refused;
  * an event has its time before anything looks at it, when the filter wants all properties, and
    only then; a time in the query is nothing the parser gets to see;
  * a filter for another namespace is looked at with its own query when it is written, and
    switched on with one no event meets; it listens there until it goes;
  * unless there are exactly the two tables, or when they cannot be written, nothing is changed;
  * without memory everything is given back.

Requires gcc with 32-bit support (gcc-multilib) and its sanitizer runtimes.

Usage:  python3 test/host/exwbem_eventsystem_hosttest.py [--rounds N] [--seed N]
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import HOSTED_EXCORE_SOURCES, ROOT, build_driver, check, report, temporary_path    # noqa: E402
import exwbem_query_hosttest as queries                                                           # noqa: E402

HOST_FOLDER = os.path.join(ROOT, "test", "host")
MODULE_FOLDER = os.path.join(ROOT, "modules", "exwbem")
SOURCES = [os.path.join(HOST_FOLDER, name) for name in ("exwbem_eventsystem_hostdriver.c", "exwbem_hostmodel.c")] + \
          [os.path.join(MODULE_FOLDER, name) for name in ("exwbem_eventsystem.c", "exwbem_query.c", "exwbem_condition.c")] + HOSTED_EXCORE_SOURCES


def from_hex(digits):
    return "" if digits == "-" else bytes.fromhex(digits).decode("utf-16-be")


def test_tables(program):
    for kind, wanted, what in (("usual", "6\t3", "two tables: three methods of each, and three imports"), ("one", "0\t0", "a table is missing: nothing"),
                               ("three", "0\t0", "one table too many: nothing"), ("locked", "0\t0", "tables that cannot be written: nothing")):
        driver = queries.Driver(program)
        said = driver.ask("LOAD", kind)
        check(said == wanted, "%s (%s)" % (what, said))
        driver.ask("FILTER", 1, 0, queries.to_hex("SELECT * FROM A WHERE B LIKE 'c'"))
        check((driver.ask("READY", 1) == "refused") == (kind != "usual"), "%s: a query with LIKE" % kind)
        driver.ask("END", 1)
        end(driver, 0)


def end(driver, blocks):
    check(int(driver.ask("BLOCKS")) == blocks, "every block of memory has been given back")
    driver.process.stdin.close()
    check(driver.process.wait() == 0, "the driver ran to its end (sanitizers silent)")


WRONG_QUERIES = [text for text in queries.WRONG_QUERIES if "LIKE" in text and " GROUP " not in text and "ASSOCIATORS" not in text and "'like'" not in text]


NO_EVENTS = 'SELECT * FROM __NamespaceCreationEvent WHERE TargetNamespace.Name = ""'


def test_other_namespaces(driver, chance, rounds):
    """Filters for the events of another namespace, among ordinary ones."""
    things = [chance.thing() for _ in range(6)]
    numbers = [driver.define(thing) for thing in things]
    for index in range(rounds):
        tree, number = chance.tree(chance.of.randrange(3)), 100 + index % 20
        query = "SELECT %s FROM A WHERE %s" % (chance.of.choice(["*", "Text"]), chance.write(tree))
        namespace = chance.of.choice(["root\\cimv2", "\\\\.\\root\\a b", "root/x", "\u00e4", ""])
        text = '[EventNamespace="%s"] %s' % (namespace, query)
        driver.ask("END" if index >= 20 else "BLOCKS", number)
        check(index < 20 or driver.ask("FAR", number) == "no", "a filter that has gone listens nowhere")
        driver.ask("FILTER", number, chance.of.randrange(2), queries.to_hex(text))
        if not namespace:                                       # that is no query, for anybody
            check(driver.ask("CHECK", number) in (queries.to_hex(text), "refused"), "%r is left to the parser" % text)
            driver.ask("END", number)
            driver.ask("FILTER", number, 0, queries.to_hex(query))
            continue
        looked_at = driver.ask("CHECK", number)                 # somebody writes it
        plain = queries.to_hex(query)
        driver.ask("FILTER", 199, 0, plain)
        check(looked_at == driver.ask("CHECK", 199), "%r is looked at like its query alone" % text)
        driver.ask("END", 199)
        check(driver.ask("FAR", number) == "no", "%r does not listen before it is switched on" % text)
        for _ in range(chance.of.randrange(1, 3)):
            said = [from_hex(part) for part in driver.ask("READY", number).split("\t")]
            check(said == [NO_EVENTS, NO_EVENTS], "%r is switched on with a query no event meets: %r" % (text, said))
        check(from_hex(driver.ask("FAR", number)) == text, "%r listens in the other namespace" % text)
        given = ",".join(map(str, numbers))
        check(driver.ask("GIVE", number, given) == given, "%r: every event from there goes on as it is" % text)
        if index % 25 == 0:
            check(driver.ask("WITHOUT-MEMORY", number, given).isdigit(), "%r without memory" % text)
    for number in range(100, 100 + min(rounds, 20)):
        driver.ask("END", number)


def test_filters(driver, chance, rounds):
    things = [chance.thing() for _ in range(40)]
    numbers = [driver.define(thing) for thing in things]
    test_other_namespaces(driver, chance, rounds // 5)
    unknown = {name.lower() for name in chance.unknown}
    for text in WRONG_QUERIES:
        driver.ask("FILTER", 0, 0, queries.to_hex(text))
        check(driver.ask("READY", 0) == "refused", "%r is refused" % text[:60])
        check(driver.ask("TREE", queries.to_hex(text)) == "refused", "%r is refused, as a text" % text[:60])
        driver.ask("END", 0)
    alive, looked_at, passed_on = set(), 0, 0
    for index in range(rounds):
        tree, number = chance.tree(chance.of.randrange(5)), index % 50
        names = chance.of.choice(["*", "*", "Text", "Number, In", "Text, TIME_CREATED"])
        needs_unknown = bool(unknown & (queries.names_in(tree) | set(names.lower().split(", "))))
        condition = "SELECT %s FROM A WITHIN 5 WHERE %s" % (names, chance.write(tree))
        group = " GROUP WITHIN 10 BY In.Text HAVING NumberOfEvents > 3" if chance.of.random() < 0.25 else ""
        text, digits = condition + group, queries.to_hex(condition + group)
        if number in alive:                                     # some filters stay for a while, beside the others
            driver.ask("END", number)
        driver.ask("FILTER", number, chance.of.randrange(2), digits)
        alive.add(number)
        said = driver.ask("READY", number).split("\t")
        check(len(said) == 2, "%r is not refused" % text)
        if len(said) != 2:
            continue
        covering = from_hex(said[0])
        check(from_hex(said[1]) == covering, "%r: the text and what has been taken apart are the same" % text)
        check((covering == text) == (not queries.has_like(tree) and not needs_unknown), "%r becomes %r" % (text, covering))
        check(covering.endswith(group), "%r keeps what stands behind the condition: %r" % (text, covering))
        check(from_hex(driver.ask("TEXT", number).split("\t")[0]) == covering, "%r: without the parser" % text)
        check(from_hex(driver.ask("TREE", digits)) == covering, "%r: a condition from the text" % text)
        given, weaker = queries.Reader(covering[:len(covering) - len(group)]).query()
        check(not unknown & queries.names_in(weaker), "%r: the parser gets no word it does not know: %r" % (text, covering))
        check(", ".join(given) == ("*" if needs_unknown else names), "%r: no property more" % text)
        met = [own for own, thing in zip(numbers, things) if queries.evaluate(weaker, thing) == queries.SO]
        wanted = [own for own, thing in zip(numbers, things) if queries.evaluate(tree, thing) == queries.SO]
        check(set(wanted) <= set(met), "%r is weaker than %r" % (covering, text))
        if met:
            chance.of.shuffle(met)
            told = driver.ask("TELL", number, ",".join(map(str, met)))
            marks = ("t" if given == ["*"] else "") + ("s" if needs_unknown and names != "*" else "")
            right = ",".join(str(own) + marks for own in met if own in wanted) or "none"
            check(told == right, "%r: %s go on, not %s" % (text, right, told))
            looked_at += len(met)
            passed_on += len(wanted)
            if index % 40 == 0:
                check(driver.ask("WITHOUT-MEMORY", number, ",".join(map(str, met))).isdigit(), "%r without memory" % text)
        if chance.of.random() < 0.6:
            driver.ask("END", number)
            alive.remove(number)
    for number in alive:
        driver.ask("END", number)
    check(rounds < passed_on < looked_at, "enough events to look at: %d of %d go on" % (passed_on, looked_at))
    end(driver, sum(queries.thing_blocks(thing) for thing in driver.defined))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=1500)
    parser.add_argument("--seed", type=int, default=2000)
    arguments = parser.parse_args()
    program = temporary_path("exwbem_eventsystem_hostdriver")
    build_driver(program, SOURCES, include_dirs=(MODULE_FOLDER, HOST_FOLDER), target_32bit=True, libraries=("-lm",),
                 extra_flags=("-fshort-wchar", "-fms-extensions", "-Wno-unused-function", "-Wno-attributes", "-DEXCORE_HOSTED"))
    test_tables(program)
    driver = queries.Driver(program)
    driver.ask("LOAD", "usual")
    test_filters(driver, queries.Chance(arguments.seed, queries.UNKNOWN_OF_EVENTS), arguments.rounds)
    return report()


if __name__ == "__main__":
    sys.exit(main())
