"""Usage: python3 read_v2.py IN.json OUT.json [STATS.json]
       python3 read_v2.py --resume IN.json OUT.json [STATS.json]

IN is a JSON array of schema 2 reader inputs; OUT gets their results, in the same order. An input the rule refuses
gives {"error": message} in its place, so a caller can tell a refusal from a result. STATS, when given, gets counts of
which tests of the rule ran and how they ended, over every input (for a coverage report; never part of a result).

With --resume, IN is a JSON array of {"input": ..., "state": ...}: each input is read on from its state (a checkpoint
as a result's "resume" gives it). A read that does not happen gives {"error": message, "outcome": outcome} in its
place, the outcome one of "contradiction", "not-resumable" or "refused".
"""

import json
import sys

from receipt_pool.reader_v2 import BadState, Contradiction, InputError, NotResumable, SeatInputError, read_v2


def count(stats, name):
    stats[name] = stats.get(name, 0) + 1


def refused(e, stats):
    count(stats, "input.refused")
    if isinstance(e, SeatInputError):
        count(stats, "input.refused.seat")
    return {"error": str(e)}


def read_one(x, stats):
    try:
        return read_v2(x, stats=stats)
    except ValueError as e:  # an InputError, or a malformed field (bytes that are not hex)
        return refused(e, stats)


def resume_one(item, stats):
    count(stats, "resume.pairs")
    try:
        out = read_v2(item.get("input"), item.get("state"), stats=stats)
    except (Contradiction, NotResumable) as e:
        count(stats, "resume.badState" if isinstance(e, BadState) else "resume." + e.outcome)
        return {"error": str(e), "outcome": e.outcome}
    except ValueError as e:
        return dict(refused(e, stats), outcome=InputError.outcome)
    count(stats, "resume.read")
    return out


def main(argv):
    resume = len(argv) > 1 and argv[1] == "--resume"
    args = argv[2:] if resume else argv[1:]
    if len(args) not in (2, 3):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    with open(args[0]) as f:
        inputs = json.load(f)
    stats = {}
    one = resume_one if resume else read_one
    outputs = [one(x, stats) for x in inputs]
    with open(args[1], "w") as f:
        json.dump(outputs, f, indent=2)
        f.write("\n")
    if len(args) == 3:
        with open(args[2], "w") as f:
            json.dump(stats, f, indent=2, sort_keys=True)
            f.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
