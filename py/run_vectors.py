"""Checks this reader against the shared test vectors. Exit 1 on any mismatch."""

import json
import os
import sys
import time

from receipt_pool import chunk_address, raw_schema, read, recover_compact, terms_valid_bytes
from receipt_pool.formats import (acc_next, base45_decode, base45_encode, decode_qr, encode_record,
                                  record_page_address)

VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "vectors")


def load(name):
    with open(os.path.join(VECTORS, name)) as f:
        return json.load(f)


def hexb(s):
    return bytes.fromhex(s[2:] if s.startswith("0x") else s)


def first_difference(path, got, want):
    if type(got) is not type(want):
        return f"{path}: got {json.dumps(got)}, want {json.dumps(want)}"
    if isinstance(want, dict):
        for k in sorted(set(got) | set(want)):
            if k not in got or k not in want:
                return f"{path}.{k}: present in {'got' if k in got else 'want'} only"
            d = first_difference(f"{path}.{k}", got[k], want[k])
            if d:
                return d
        return None
    if isinstance(want, list):
        for i, (g, w) in enumerate(zip(got, want)):
            d = first_difference(f"{path}[{i}]", g, w)
            if d:
                return d
        if len(got) != len(want):
            return f"{path}: length {len(got)}, want {len(want)}"
        return None
    return None if got == want else f"{path}: got {json.dumps(got)}, want {json.dumps(want)}"


class Tally:
    def __init__(self):
        self.files = {}

    def check(self, file, name, ok, detail=""):
        counts = self.files.setdefault(file, [0, 0])
        if ok:
            counts[0] += 1
        else:
            counts[1] += 1
            print(f"MISMATCH {file} {name}: {detail}")


def main():
    t0 = time.time()
    tally = Tally()

    for case in load("reader.json")["cases"]:
        got = read(case["input"])
        diff = first_difference("output", got, case["output"])
        tally.check("reader.json", case["name"], diff is None, diff)

    terms = load("terms.json")
    n_slots = int(terms["N"])
    for item in terms["encodings"] + terms["raw"]:
        raw = hexb(item["bytes"])
        schema, valid = str(raw_schema(raw)), terms_valid_bytes(raw, n_slots)
        ok = schema == item["schema"] and valid == item["valid"]
        tally.check("terms.json", item["name"], ok,
                    f"schema {schema} valid {valid}, want schema {item['schema']} valid {item['valid']}")

    for case in load("signatures.json")["cases"]:
        addr = recover_compact(hexb(case["digest"]), hexb(case["sig"]))
        got = None if addr is None else "0x" + addr.hex()
        tally.check("signatures.json", case["name"], got == case["recovered"],
                    f"got {got}, want {case['recovered']}")

    batch = load("batch.json")
    got = "0x" + chunk_address(hexb(batch["payload"])).hex()
    tally.check("batch.json", "root", got == batch["root"], f"got {got}, want {batch['root']}")
    got = "0x" + chunk_address(bytes(4000)).hex()
    tally.check("batch.json", "zeroBatchRoot", got == batch["zeroBatchRoot"],
                f"got {got}, want {batch['zeroBatchRoot']}")

    qr = load("qr.json")
    for c in qr["valid"]:
        q = decode_qr(hexb(c["bytes"]))
        f = c["fields"]
        got = q and {
            "eventKeyPrefix": "0x" + q["eventKeyPrefix"].hex(),
            "slot": q["slot"],
            "owner": "0x" + q["owner"].hex(),
            "doorPassSig": "0x" + q["sig"].hex(),
            "promise": q["promise"] and {
                "epoch": q["promise"]["epoch"],
                "ref": "0x" + q["promise"]["ref"].hex(),
                "expiresAt": str(q["promise"]["expiresAt"]),
                "sig": "0x" + q["promise"]["sig"].hex(),
            },
            "liveAt": None if q["liveAt"] is None else str(q["liveAt"]),
        }
        diff = first_difference(c["name"], got, f) if got else "refused"
        tally.check("qr.json", c["name"], diff is None, diff)
        tally.check("qr.json", c["name"] + " text", base45_encode(hexb(c["bytes"])) == c["text"]
                    and base45_decode(c["text"]) == hexb(c["bytes"]), c["text"])
    for c in qr["invalid"]:
        tally.check("qr.json", c["name"], decode_qr(hexb(c["bytes"])) is None, "accepted")
    for x in qr["base45"]["valid"]:
        tally.check("qr.json", x["text"], base45_encode(hexb(x["bytes"])) == x["text"]
                    and base45_decode(x["text"]) == hexb(x["bytes"]), x["bytes"])
    for t in qr["base45"]["invalidText"]:
        tally.check("qr.json", t, base45_decode(t) is None, "accepted")

    rec = load("records.json")
    acc = bytes(32)
    encoded = []
    for k, r in enumerate(rec["records"]):
        args = (hexb(r["root"]), hexb(r["poster"]), int(r["time"]), int(r["blockNumber"]))
        acc = acc_next(acc, *args)
        encoded.append(encode_record(*args))
        tally.check("records.json", f"acc {k}", "0x" + acc.hex() == r["acc"], "0x" + acc.hex())
    for p in rec["pages"]:
        page = b"".join(encoded[64 * p["index"]:64 * p["index"] + 64])
        tally.check("records.json", f"page {p['index']}", "0x" + page.hex() == p["bytes"], "bytes differ")
        got = "0x" + record_page_address(page).hex()
        tally.check("records.json", f"page {p['index']} address", got == p["address"], got)

    failed = 0
    for file, (p, f) in tally.files.items():
        print(f"{file}: {p} passed, {f} failed")
        failed += f
    print(f"{'FAIL' if failed else 'OK'} in {time.time() - t0:.1f}s")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
