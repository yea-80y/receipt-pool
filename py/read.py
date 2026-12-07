"""Usage: python3 read.py IN.json OUT.json  (IN = JSON array of reader inputs; OUT = outputs, same order)."""

import json
import sys

from receipt_pool import read


def main(argv):
    if len(argv) != 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    with open(argv[1]) as f:
        inputs = json.load(f)
    outputs = [read(x) for x in inputs]
    with open(argv[2], "w") as f:
        json.dump(outputs, f, indent=2)
        f.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
