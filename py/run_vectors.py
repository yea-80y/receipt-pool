"""Checks this reader against the shared test vectors. Exit 1 on any mismatch."""

import json
import os
import sys
import time

from receipt_pool import chunk_address, raw_schema, read, recover_compact, terms_valid_bytes
from receipt_pool.batch import (build_batch, entry_at, entry_proof, tag_at, tags_proof, verify_entry_proof,
                                verify_segment, verify_tags_proof)
from receipt_pool.classes import (check_class_table, class_of_slot, class_root, decode_class_table,
                                  encode_class_table)
from receipt_pool.formats import (acc_next, base45_decode, base45_encode, decode_qr, encode_record,
                                  record_page_address)
from receipt_pool.terms_v2 import TermsV2, check_terms_v2, encode_terms_v2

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


def hexes(xs):
    return [hexb(x) for x in xs]


def check_batch(tally, v):
    f = "batch.json"
    payload = hexb(v["payload"])
    entries = hexes(v["entries"])
    tally.check(f, "layout", build_batch(entries) == payload, "build(entries) differs from payload")
    tally.check(f, "entry_at", all(entry_at(payload, i) == e for i, e in enumerate(entries)), "entry_at differs")
    root = chunk_address(payload)
    tally.check(f, "root", "0x" + root.hex() == v["root"], "0x" + root.hex())
    got = "0x" + chunk_address(bytes(4000)).hex()
    tally.check(f, "zeroBatchRoot", got == v["zeroBatchRoot"], f"got {got}, want {v['zeroBatchRoot']}")
    for p in v["proofs"]:
        ok = (p["segmentIndex"] == 100 + p["place"] and hexb(p["segment"]) == tag_at(payload, p["place"])
              and verify_segment(root, 4000, p["segmentIndex"], hexb(p["segment"]), hexes(p["path"])))
        tally.check(f, f"tag segment {p['place']}", ok, "refused")
    for b in v["entryProofs"]["bodySegments"]:
        tally.check(f, f"body segment {b['place']}", b["first"] == 4 * b["place"], str(b["first"]))
    for c in v["entryProofs"]["cases"]:
        paths = [hexes(p) for p in c["paths"]]
        got = verify_entry_proof(root, c["place"], hexb(c["entry"]), paths)
        tally.check(f, "entry " + c["name"], got == c["valid"], f"verify gave {got}")
        if c["valid"]:
            tally.check(f, "entry paths " + c["name"], entry_proof(payload, c["place"]) == paths, "paths differ")
    tp = v["tagsProof"]
    tally.check(f, "tags", [tag_at(payload, i) for i in range(25)] == hexes(tp["tags"]), "tags differ")
    tally.check(f, "tags proof", tags_proof(payload) == hexes(tp["proof"]), "proof differs")
    for c in tp["cases"]:
        got = verify_tags_proof(hexb(c["root"]), hexes(c["tags"]), hexes(c["proof"]))
        tally.check(f, "tags " + c["name"], got == c["valid"], f"verify gave {got}")


def triples(classes):
    return [(c["id"], c["firstSlot"], c["slotCount"]) for c in classes]


def check_classes(tally, v):
    f = "classes.json"
    ek = hexb(v["eventKey"])
    for t in v["tables"]:
        table = triples(t["classes"])
        ok = ("0x" + encode_class_table(table).hex() == t["table"]
              and "0x" + class_root(ek, t["N"], table).hex() == t["root"]
              and decode_class_table(hexb(t["table"])) == table)
        tally.check(f, t["name"] + " table and root", ok, "differs")
        got = check_class_table(table, t["N"])
        tally.check(f, t["name"] + " check", got == t["check"], f"got {got}, want {t['check']}")
    for d in v["decode"]:
        got = decode_class_table(hexb(d["bytes"]))
        want = None if d["classes"] is None else triples(d["classes"])
        tally.check(f, "decode " + d["name"], got == want, f"got {got}")
    table = triples(v["classOfSlot"]["classes"])
    for s in v["classOfSlot"]["slots"]:
        c = class_of_slot(table, s["slot"])
        got = None if c is None else c[0]
        tally.check(f, f"class of slot {s['slot']}", got == s["id"], f"got {got}")


def terms_v2_from_json(t):
    return TermsV2(
        schema=t["schema"],
        classes=[(c["id"], c["moveMode"], c["maxMoves"], c["payMode"], c["firstSlot"], c["slotCount"])
                 for c in t["classes"]],
        transfer_cutoff=int(t["transferCutoff"]),
        witnesses=[(hexb(w["key"]), int(w["notAfter"]), w["firstSlot"], w["slotCount"]) for w in t["witnesses"]],
        delegates=[(hexb(d["key"]), d["scopes"], int(d["notAfter"])) for d in t["delegates"]],
        posters=[(p["kind"], hexb(p["key"])) for p in t["posters"]],
        claim_key=hexb(t["claimKey"]),
        seat_book=hexb(t["seatBook"]),
        modules=hexes(t["modules"]),
        order_key=hexb(t["orderKey"]),
        meta_ref=hexb(t["metaRef"]),
    )


def check_terms_v2_file(tally, v):
    f = "terms-v2.json"
    ek = hexb(v["eventKey"])
    for c in v["encodings"]:
        got = "0x" + encode_terms_v2(terms_v2_from_json(c["terms"])).hex()
        tally.check(f, c["name"] + " encoding", got == c["bytes"], "bytes differ")
    for c in v["encodings"] + v["raw"]:
        got = check_terms_v2(hexb(c["bytes"]), v["N"], ek, hexb(c["root"]))
        want = {k: c[k] for k in ("schema", "verdict", "reason", "unsupportedClasses") if k in c}
        diff = first_difference(c["name"], got, want)
        tally.check(f, c["name"], diff is None, diff)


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

    check_batch(tally, load("batch.json"))
    check_classes(tally, load("classes.json"))
    check_terms_v2_file(tally, load("terms-v2.json"))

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
