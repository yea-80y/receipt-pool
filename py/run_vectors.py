"""Checks this reader against the shared test vectors. Exit 1 on any mismatch."""

import json
import os
import sys
import time

from receipt_pool import chunk_address, keccak256, raw_schema, read, recover_compact, terms_valid_bytes
from receipt_pool.batch import (build_batch, entry_at, entry_proof, tag_at, tags_proof, verify_entry_proof,
                                verify_segment, verify_tags_proof)
from receipt_pool.claim import (claim_key_of, hc_key, hc_keystream, hc_mac, ticket_secret, try_open_claim)
from receipt_pool.eip712 import paid_digest, paid_struct_hash, post_digest, post_struct_hash, refuse_digest
from receipt_pool.elligator import (ed_decode, ed_encode, ed_order_dividing_8, hidden_key_pair, reveal_public,
                                    torsion)
from receipt_pool.reader import domain_separator
from receipt_pool.reader_v2 import Contradiction, NotResumable, read_v2, sale_secret
from receipt_pool.secp256k1 import address_of
from receipt_pool.x25519 import public_key, shared_secret, x25519
from receipt_pool.classes import (check_class_table, class_of_slot, class_root, decode_class_table,
                                  encode_class_table)
from receipt_pool.formats import (acc_next, base45_decode, base45_encode, decode_qr, decode_signed_refuse,
                                  encode_record, encode_signed_refuse, record_page_address)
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


def containers(x, found=None):
    """The ids of every list and dict in a JSON value (to show that two values share none)."""
    found = set() if found is None else found
    if isinstance(x, (list, dict)):
        found.add(id(x))
        for y in (x.values() if isinstance(x, dict) else x):
            containers(y, found)
    return found


def resume_outcome(inp, state):
    """What resuming gives when it does not read: its outcome, or "read" when it reads."""
    try:
        read_v2(inp, state)
    except (Contradiction, NotResumable) as e:
        return e.outcome
    except ValueError:  # an InputError, or a malformed field: the input is refused
        return "refused"
    return "read"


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
              and "0x" + class_root(ek, t["N"], hexb(t["seatBook"]), table).hex() == t["root"]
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


def label_random(label):
    """The vectors' random function: call j gives the first n bytes of keccak256(label + "/" + j)."""
    calls = [0]

    def random(n):
        out = keccak256(f"{label}/{calls[0]}".encode())[:n]
        calls[0] += 1
        return out
    return random


def found_to_json(f):
    if f is None:
        return None
    return {"slot": f.slot, "flags": f.flags, "owner": "0x" + f.owner.hex(), "ref": "0x" + f.ref.hex(),
            "tag": "0x" + f.tag.hex(), "signer": None if f.signer is None else "0x" + f.signer.hex(),
            "ticketSecret": "0x" + f.ticket_secret.hex()}


# The order of k times a point of order 8.
TORSION_ORDER = {0: 1, 1: 8, 2: 4, 3: 8, 4: 2, 5: 8, 6: 4, 7: 8}


def check_claims(tally, v):
    f = "claims.json"
    ctx = v["context"]
    chain_id, pool = int(ctx["chainId"]), hexb(ctx["pool"])
    tally.check(f, "domain separator", "0x" + domain_separator(chain_id, pool).hex() == ctx["domainSeparator"], "differs")
    tally.check(f, "witness", "0x" + address_of(hexb(v["witness"]["privateKey"])).hex() == v["witness"]["address"],
                "address differs")
    tally.check(f, "sizes", v["sizes"] == {"entry": 160, "tag": 32, "mac": 6, "pt": 122}, json.dumps(v["sizes"]))

    def check_key(c):
        ek, k_e = hexb(c["eventKey"]), hexb(c["kE"])
        secret, public = claim_key_of(ek, k_e)
        ok = "0x" + secret.hex() == c["claimSecret"] and "0x" + public.hex() == c["claimPublic"]
        tally.check(f, c["name"] + " claim key", ok, "differs")
        return int(c["chainId"]), hexb(c["pool"]), ek, secret, public

    for c in v["positive"]:
        name = c["name"]
        cid, pl, ek, claim_secret, claim_public = check_key(c)
        buyer = c["buyer"]
        secret, hidden, tweak, tries = hidden_key_pair(label_random(c["random"]["label"]))
        tally.check(f, name + " draws", (tries == c["random"]["tries"] and "0x" + secret.hex() == buyer["secret"]
                                         and tweak == buyer["tweak"] and "0x" + hidden.hex() == buyer["tag"]),
                    f"tries {tries} tweak {tweak} tag 0x{hidden.hex()}")
        small = ed_decode(hexb(buyer["smallOrderPoint"]))
        ok = (small is not None and ed_encode(torsion(tweak)) == hexb(buyer["smallOrderPoint"])
              and ed_order_dividing_8(small) == TORSION_ORDER[tweak & 7])
        tally.check(f, name + " small-order point", ok, buyer["smallOrderPoint"])
        tally.check(f, name + " tweak bits", buyer["signHigh"] == bool(tweak & 8) and buyer["topBits"] == tweak & 0xC0,
                    "differ")
        tally.check(f, name + " public key", "0x" + public_key(secret).hex() == buyer["publicKey"], "differs")
        tag = hexb(buyer["tag"])
        revealed = reveal_public(tag)
        tally.check(f, name + " revealed", "0x" + revealed.hex() == buyer["revealed"], "0x" + revealed.hex())
        s = hexb(c["S"])
        tally.check(f, name + " S", x25519(claim_secret, revealed) == s and x25519(secret, claim_public) == s,
                    "the two sides disagree with the vector")
        k = hc_key(cid, pl, ek, s, tag)
        tally.check(f, name + " K", "0x" + k.hex() == c["K"], "0x" + k.hex())
        ks = hc_keystream(k)
        tally.check(f, name + " keystream", "0x" + ks.hex() == c["keystream"], "differs")
        paid = c["paid"]
        m = paid["message"]
        fields = (hexb(m["eventKey"]), m["slot"], hexb(m["tag"]), m["flags"], hexb(m["owner"]), hexb(m["ref"]))
        tally.check(f, name + " paid fields", fields[0] == ek and fields[2] == tag, "eventKey or tag differ")
        tally.check(f, name + " paid struct hash", "0x" + paid_struct_hash(*fields).hex() == paid["structHash"], "differs")
        digest = paid_digest(cid, pl, *fields)
        tally.check(f, name + " paid digest", "0x" + digest.hex() == paid["digest"], "differs")
        sig = hexb(paid["sig"])
        signer = recover_compact(digest, sig)
        ok = (signer is not None and "0x" + signer.hex() == paid["signer"]
              and "0x" + address_of(hexb(paid["signerPrivateKey"])).hex() == paid["signer"])
        tally.check(f, name + " paid signer", ok, "differs")
        pt = m["slot"].to_bytes(4, "big") + bytes([1, m["flags"]]) + fields[4] + fields[5] + sig
        tally.check(f, name + " pt", "0x" + pt.hex() == c["pt"], "differs")
        ct = bytes(a ^ b for a, b in zip(pt, ks))
        tally.check(f, name + " ct", "0x" + ct.hex() == c["ct"], "differs")
        mac = hc_mac(k, ct)
        tally.check(f, name + " mac", "0x" + mac.hex() == c["mac"], "differs")
        tally.check(f, name + " entry", tag + mac + ct == hexb(c["entry"]), "differs")
        b = ticket_secret(cid, pl, ek, s, tag, m["slot"])
        tally.check(f, name + " ticket secret", "0x" + b.hex() == c["ticketSecret"], "differs")
        got = found_to_json(try_open_claim(cid, pl, ek, claim_secret, hexb(c["entry"])))
        diff = first_difference(name, got, c["expected"])
        tally.check(f, name + " opened", diff is None, diff)

    for c in v["negative"]:
        name = c["name"]
        cid, pl, ek, claim_secret, _ = check_key(c)
        entry = hexb(c["entry"])
        if "revealed" in c:
            revealed = reveal_public(entry[:32])
            ok = ("0x" + revealed.hex() == c["revealed"] and x25519(claim_secret, revealed) == hexb(c["S"])
                  and shared_secret(claim_secret, revealed) is None)
            tally.check(f, name + " small order", ok, "0x" + revealed.hex())
        got = found_to_json(try_open_claim(cid, pl, ek, claim_secret, entry))
        diff = first_difference(name, got, c["expected"])
        tally.check(f, name, diff is None, diff)


def check_refuse(tally, v):
    """A signed Refuse as bytes (SPEC.md 7.7, PROVISIONAL): the fields, the bytes back, the base45 text and the signer."""
    f = "refuse.json"
    chain_id, pool = int(v["chainId"]), hexb(v["pool"])
    for c in v["cases"]:
        raw, m = hexb(c["bytes"]), c["message"]
        r = decode_signed_refuse(raw)
        want = {"eventKey": hexb(m["eventKey"]), "slot": m["slot"], "epoch": m["epoch"], "sig": hexb(c["sig"])}
        tally.check(f, c["name"], r == want, "refused" if r is None else "fields differ")
        if r is None:
            continue
        back = encode_signed_refuse(r["eventKey"], r["slot"], r["epoch"], r["sig"])
        tally.check(f, c["name"] + " bytes", back == raw, "0x" + back.hex())
        tally.check(f, c["name"] + " text", base45_encode(raw) == c["text"] and base45_decode(c["text"]) == raw, c["text"])
        signer = recover_compact(refuse_digest(chain_id, pool, r["eventKey"], r["slot"], r["epoch"]), r["sig"])
        tally.check(f, c["name"] + " signer", signer is not None and "0x" + signer.hex() == c["signer"],
                    "recovers another signer")
    for c in v["refused"]:
        tally.check(f, c["name"], decode_signed_refuse(hexb(c["bytes"])) is None, "accepted")


def check_typed_data(tally, v):
    """The Paid and Post entries (the other types are the schema 1 reader's and are not repeated here)."""
    f = "typed-data.json"
    d = v["domain"]
    chain_id, pool = int(d["chainId"]), hexb(d["verifyingContract"])
    ok = d["name"] == "Receipt Pool" and d["version"] == "1"
    tally.check(f, "domain", ok and "0x" + domain_separator(chain_id, pool).hex() == v["domainSeparator"], "differs")
    signer = v["signer"]
    tally.check(f, "signer", "0x" + address_of(hexb(v["signerPrivateKey"])).hex() == signer, "differs")
    m = v["Paid"]["message"]
    fields = (hexb(m["eventKey"]), m["slot"], hexb(m["tag"]), m["flags"], hexb(m["owner"]), hexb(m["ref"]))
    items = {
        "Paid": (paid_struct_hash(*fields), paid_digest(chain_id, pool, *fields)),
    }
    m = v["Post"]["message"]
    fields = (hexb(m["root"]), int(m["deadline"]), int(m["seq"]))
    items["Post"] = (post_struct_hash(*fields), post_digest(chain_id, pool, *fields))
    for name, (struct_hash, digest) in items.items():
        x = v[name]
        tally.check(f, name + " struct hash", "0x" + struct_hash.hex() == x["structHash"], "0x" + struct_hash.hex())
        tally.check(f, name + " digest", "0x" + digest.hex() == x["digest"], "0x" + digest.hex())
        got = recover_compact(digest, hexb(x["sig"]))
        tally.check(f, name + " signature", got is not None and "0x" + got.hex() == signer, "recovers another signer")


# The same fields and forms as test/vectors.test.ts: a form the JSON does not write is refused by both readers.
JSON_FORM_FIELDS = (("event", "chainId"), ("event", "versions", 0, "time"), ("atBlock",), ("batches", 0, "time"),
                    ("batches", 0, "blockNumber"), ("seats", "versionBlocks", 0), ("seats", "sales", 0, "block"))
# A state's; -1 is the first ticket with a saleBlock.
JSON_FORM_STATE_FIELDS = (("chainId",), ("atBlock",), ("versions", 0, "block"), ("sales", 0, "block"),
                          ("tickets", -1, "saleBlock"))


def other_forms(s):
    """Every one is another spelling of the field's value s, or not a decimal string at all."""
    return (int(s), True, [], " " + s, "", hex(int(s)), "0" + s, "+" + s, s + "\n", "١" + s, "-0", "1" + "0" * 78)


def check_json_forms(tally, v2):
    """chainId, times and block numbers are read only as decimal strings in the one form: a JSON number above 2^53 is
    one value here and another in JavaScript, and "-0" or "007" is a spelling BigInt reads and no writer makes, so a
    reader that took one would differ from the other reader on the same input. In a state: a contradiction."""
    def forms(base, paths, want, run):
        tally.check("json forms", "the base", run(base) == "read", "the base does not read")
        for path in paths:
            s = base
            for k in path:
                s = s[k]
            for form in other_forms(s):
                x = json.loads(json.dumps(base))
                at = x
                for k in path[:-1]:
                    at = at[k]
                at[path[-1]] = form
                got = run(x)
                tally.check("json forms", f"{'.'.join(map(str, path))} {json.dumps(form)}", got == want,
                            f"got {got}, want {want}")

    def full(x):
        try:
            read_v2(x)
        except ValueError:
            return "refused"
        return "read"

    base = next(c["input"] for c in v2["cases"] if c["name"] == "seat/ticket")
    forms(base, JSON_FORM_FIELDS, "refused", full)
    # The form's two ends read: "0", and 2^256 - 1 (78 digits, the most), as the chainId and as both times.
    top = str((1 << 256) - 1)
    for chain_id, t in (("0", top), (top, "0")):
        x = json.loads(json.dumps(base))
        x["event"]["chainId"] = chain_id
        x["event"]["versions"][0]["time"] = t
        x["batches"][0]["time"] = t
        tally.check("json forms", f"chainId {chain_id}, times {t}", full(x) == "read", "refused a value in the form")
    c = next(r for r in v2["resumed"]
             if r["state"]["sales"] and any(t["saleBlock"] is not None for t in r["state"]["tickets"]))
    k = next(i for i, t in enumerate(c["state"]["tickets"]) if t["saleBlock"] is not None)
    paths = tuple(tuple(k if q == -1 else q for q in p) for p in JSON_FORM_STATE_FIELDS)
    forms(c["state"], paths, "contradiction", lambda x: resume_outcome(c["input"], x))


def main():
    t0 = time.time()
    tally = Tally()

    check_claims(tally, load("claims.json"))
    check_typed_data(tally, load("typed-data.json"))
    check_refuse(tally, load("refuse.json"))

    v2 = load("reader-v2.json")
    for case in v2["cases"]:
        got = read_v2(case["input"])
        diff = first_difference("output", got, case["output"])
        tally.check("reader-v2.json", case["name"], diff is None, diff)
    for case in v2["refused"]:
        try:
            read_v2(case["input"])
            refused = False
        except ValueError:  # InputError is a ValueError, and so is a malformed field
            refused = True
        tally.check("reader-v2.json", case["name"], refused, "accepted an input the rule refuses")
    for case in v2["resumed"]:
        state = case["state"]
        before = json.dumps(state, sort_keys=True)
        try:
            got = read_v2(case["input"], state)
        except Exception as e:  # a refusal where a read is wanted: a mismatch of this case, the others still run
            tally.check("reader-v2.json", case["name"], False, f"refused ({type(e).__name__}: {e}), want a read")
            continue
        diff = first_difference("output", got, case["output"])
        if diff is None and json.dumps(state, sort_keys=True) != before:
            diff = "the state given was changed"
        if diff is None and containers(got) & containers(state):
            diff = "the result shares a list or object with the state"
        tally.check("reader-v2.json", case["name"], diff is None, diff)
    for case in v2["resumeRefused"]:
        got = resume_outcome(case["input"], case["state"])
        tally.check("reader-v2.json", case["name"], got == case["outcome"], f"got {got}, want {case['outcome']}")
    check_json_forms(tally, v2)

    for c in load("seat-secret.json")["cases"]:
        got = sale_secret(int(c["chainId"]), hexb(c["pool"]), hexb(c["eventKey"]), hexb(c["book"]), hexb(c["claimSecret"]),
                          hexb(c["keyPart"]), c["slot"])
        want = c["secret"]
        tally.check("seat-secret.json", c["name"], (got is None and want is None) or (got is not None and "0x" + got.hex() == want),
                    "got " + ("none" if got is None else "0x" + got.hex()))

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
