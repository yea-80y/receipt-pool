"""Usage: python3 read_v2.py IN.json OUT.json [STATS.json]

IN is a JSON array of schema 2 reader inputs; OUT gets their results, in the same order. An input the rule refuses
gives {"error": message} in its place, so a caller can tell a refusal from a result. STATS, when given, gets counts of
which tests of the rule ran and how they ended, over every input (for a coverage report; never part of a result).
"""

import json
import sys

from receipt_pool.reader_v2 import InputError, SeatInputError, read_v2


def read_one(x, stats):
    try:
        return read_v2(x, stats=stats)
    except (InputError, ValueError) as e:
        stats["input.refused"] = stats.get("input.refused", 0) + 1
        if isinstance(e, SeatInputError):
            stats["input.refused.seat"] = stats.get("input.refused.seat", 0) + 1
        return {"error": str(e)}


def main(argv):
    if len(argv) not in (3, 4):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    with open(argv[1]) as f:
        inputs = json.load(f)
    stats = {}
    outputs = [read_one(x, stats) for x in inputs]
    with open(argv[2], "w") as f:
        json.dump(outputs, f, indent=2)
        f.write("\n")
    if len(argv) == 4:
        with open(argv[3], "w") as f:
            json.dump(stats, f, indent=2, sort_keys=True)
            f.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
