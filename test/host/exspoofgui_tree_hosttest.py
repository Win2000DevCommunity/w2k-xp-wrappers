#!/usr/bin/env python3
"""
exspoofgui_tree_hosttest.py -- verify modules/exspoofgui/exspoofgui_tree.c on the
build host: which processes belong to a program that was started.

  * scenes of real setup programs: one that waits for the process it has
    unpacked, one that does not, one that has ended before anybody looked, a
    browser opened at the end;
  * numbers of processes that are given to others at once, as Windows does;
  * 300 played hours of a busy Windows, in which every process and who has really
    started it is known: no stranger gets into the tree, and nobody is missing
    whose line of parents was seen.

Usage:  python3 test/host/exspoofgui_tree_hosttest.py   (exit status 0 = all pass)
"""
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import HERE, ROOT, LineDriver, build_driver, check, report, temporary_path  # noqa: E402

DRIVER = temporary_path("exspoofgui_tree_hostdriver")
MODULE = os.path.join(ROOT, "modules", "exspoofgui")


def main():
    build_driver(DRIVER, [os.path.join(HERE, "exspoofgui_tree_hostdriver.c"), os.path.join(MODULE, "exspoofgui_tree.c")],
                 include_dirs=[MODULE], extra_flags=("-fshort-wchar",))
    driver = LineDriver(DRIVER)

    def update(now, *processes):
        members, state = driver.call("update", str(now), str(now), *["%d:%d:%d" % process for process in processes]).split(" | ")
        return ([] if members == "-" else sorted(int(member) for member in members.split())), state

    system, explorer = (8, 0, 1), (400, 300, 5)

    # ---- a setup program that unpacks another one and waits for it --------------
    driver.call("begin", "500:90", "504:95")
    check(update(100, system, explorer, (500, 396, 90), (504, 500, 95)) == ([500, 504], "running"), "ExSpoof and the program")
    check(update(150, system, explorer, (500, 396, 90), (504, 500, 95), (508, 504, 120)) == ([500, 504, 508], "running"),
          "what it has unpacked")
    check(driver.call("line", "508") == "running", "its line is running")
    check(update(200, system, explorer, (500, 396, 90), (504, 500, 95)) == ([500, 504], "running"), "that has ended")
    check(driver.call("line", "508") == "running", "but the program that waited for it has not")
    check(update(250, system, explorer) == ([], "ended"), "all have ended")
    check(driver.call("line", "508") == "ended", "now its line has")

    # ---- one that does not wait, and a browser at the end -------------------------
    driver.call("begin", "500:90", "504:95")
    update(100, explorer, (500, 396, 90), (504, 500, 95))
    check(update(150, explorer, (512, 504, 140)) == ([512], "running"), "the program has ended, what it started runs")
    check(update(200, explorer, (512, 504, 140), (600, 512, 190)) == ([512, 600], "running"), "which opens a browser")
    check(update(250, explorer, (600, 512, 190)) == ([600], "running"), "and ends")
    check(driver.call("line", "512") == "ended", "its line has ended, whatever the browser does")
    check(driver.call("line", "600") == "running", "the browser's has not")

    # ---- the program had ended before anybody looked -------------------------------
    driver.call("begin", "500:90", "504:95")
    check(update(100, explorer, (512, 504, 96), (516, 512, 97), (900, 400, 98)) == ([512, 516], "running"),
          "its children are found all the same")
    driver.call("begin", "500:90", "504:95")
    check(update(100, explorer) == ([], "ended"), "nothing is left")
    check(update(150, (504, 400, 120), (508, 504, 130)) == ([], "ended"), "a stranger gets the program's number, and starts one")

    # ---- numbers given to others ----------------------------------------------------
    driver.call("begin", "500:90", "504:95")
    update(100, (500, 396, 90), (504, 500, 95))
    check(update(150, (500, 396, 90), (504, 400, 120), (508, 504, 130)) == ([500], "running"),
          "the program's number has a stranger now, who has started another one -- between two looks")
    check(update(200, (500, 396, 90), (504, 400, 120), (512, 504, 160)) == ([500], "running"), "and once more")
    driver.call("begin", "500:90", "504:95")
    update(100, (500, 396, 90), (504, 500, 95))
    check(update(150, (508, 504, 101), (504, 508, 130)) == ([504, 508], "running"),
          "the program's own child has started one that got the program's number")
    check(update(200, (508, 504, 101), (504, 508, 130), (512, 504, 160)) == ([504, 508, 512], "running"), "which starts one, too")
    check(update(250, (9, 8, 7)) == ([], "ended"), "an end")

    # ---- children before their parents in the list -----------------------------------
    driver.call("begin", "500:90", "504:95")
    check(update(100, (520, 516, 99), (516, 512, 98), (512, 504, 97), (504, 500, 95), (500, 396, 90)) ==
          ([500, 504, 512, 516, 520], "running"), "a line of four in the wrong order")

    # ---- more than there is room for ---------------------------------------------------
    driver.call("begin", "500:90", "504:95")
    many = [(1000 + 4 * number, 504, 100 + number) for number in range(400)]
    members, _ = update(600, (500, 396, 90), (504, 500, 95), *many)
    check(len(members) == 256, "400 children: as many as there is room for", str(len(members)))

    # ---- a played Windows ---------------------------------------------------------------
    source, strangers, missing, looks = random.Random(584), 0, 0, 0
    for _ in range(300):
        now, free = 100, [4 * number for number in range(2, 60)]
        source.shuffle(free)
        alive = {}                                       # number -> (parent's number, created, ours)

        def start(parent_number, ours):
            number = free.pop()                          # the number that became free last comes first
            alive[number] = (parent_number, now, ours)
            return number

        shell = start(0, False)
        launcher = start(shell, True)
        now += 1
        program = start(launcher, True)
        driver.call("begin", "%d:%d" % (launcher, alive[launcher][1]), "%d:%d" % (program, alive[program][1]))
        for _ in range(60):
            for _ in range(source.randrange(0, 4)):
                now += source.randrange(1, 9)
                if source.random() < 0.55 and free:
                    parent = source.choice(list(alive))
                    start(parent, alive[parent][2])
                elif len(alive) > 1:
                    victim = source.choice([number for number in alive if number != shell])
                    free.append(victim)
                    del alive[victim]
            now += source.randrange(1, 9)
            members, _ = update(now, *[(number, process[0], process[1]) for number, process in alive.items()])
            looks += 1
            strangers += sum(1 for number in members if not alive[number][2])
            # Whoever is ours and has a parent that is in the tree must be in it, too.
            for number, process in alive.items():
                parent = alive.get(process[0])
                if process[2] and number not in members and parent is not None and parent[2] and \
                        parent[1] <= process[1] and process[0] in members:
                    missing += 1
    check(strangers == 0, "%d looks at a busy Windows: no stranger in the tree" % looks, "%d" % strangers)
    check(missing == 0, "and nobody missing whose parent is in it", "%d" % missing)
    return report()


if __name__ == "__main__":
    sys.exit(main())
