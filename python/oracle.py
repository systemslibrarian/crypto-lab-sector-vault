"""The Sector Vault game: eight edited sectors, and for each one the question what the read returns.

Somebody who can write to the disk, but has no key, edits the stored bytes of one sector. Your job is
to predict what the owner of the key gets on the next read.

This file is a separate Python version of the game on the page. Python has no AES of its own, so the
three kinds of encryption are stand-ins made from HMAC-SHA-256 and SHAKE-256. They keep the property
that decides the outcome: XTS-AES works on each block of 16 bytes alone, EME2 works on the whole
sector at once, and AES-GCM adds a nonce and a tag. No outcome is looked up in a table. Every sector
is really written, edited and read again.
"""

import hmac
import secrets
from hashlib import shake_256

from labkit.scenario import Game, Outcome, Round, Rules

EXERCISES = ("who-notices",)
CASES = 8
MODES = ["XTS-AES", "EME2", "AES-GCM", "AES-GCM + version"]
ANSWERS = ["NO_EFFECT", "SUCCEEDS_CLEANLY", "CORRUPTED_UNDETECTED", "BAD_TAG", "STALE_VERSION"]
SECTORS, SECTOR_BYTES, BLOCK_BYTES, FIELDS = 16, 512, 16, 4

SHAPE = '"NO_EFFECT", "SUCCEEDS_CLEANLY", "CORRUPTED_UNDETECTED", "BAD_TAG" or "STALE_VERSION".'


def _read(item, place):
    if not isinstance(item, str) or item not in ANSWERS:
        raise ValueError(f"Item {place} of your list is not one of the five outcomes: {SHAPE}")
    return item


RULES = Rules("edit", SHAPE, _read, lambda prediction, answer: prediction == answer, str)


# ---------- Three kinds of encryption ----------

def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _place(sector, block=0):
    return sector.to_bytes(8, "big") + block.to_bytes(8, "big")


class BlockByBlock:
    """In place of XTS-AES. Every block of 16 bytes is a small Feistel network of its own. The sector
    number and the block number go into every round, as the tweak does in XTS."""

    def __init__(self):
        self.key = secrets.token_bytes(32)

    def _block(self, data, place, rounds):
        left, right = data[:8], data[8:]
        for number in rounds:
            left, right = right, _xor(left, hmac.digest(self.key, place + bytes([number]) + right, "sha256"))
        return right + left

    def _each(self, sector, data, rounds):
        return b"".join(self._block(data[at:at + 16], _place(sector, at // 16), rounds) for at in range(0, len(data), 16))

    def encrypt(self, sector, data):
        return self._each(sector, data, (1, 2, 3, 4))

    def decrypt(self, sector, data):
        return self._each(sector, data, (4, 3, 2, 1))


class WholeSector:
    """In place of EME2. One large Feistel network over the whole sector: the first 32 bytes change
    the rest, and the rest changes the first 32 bytes, twice. So every byte depends on every other."""

    def __init__(self):
        self.key = secrets.token_bytes(32)

    def _mix(self, sector, data, rounds):
        head, rest = data[:32], data[32:]
        for number in rounds:
            label = self.key + bytes([number]) + _place(sector)
            if number % 2:
                rest = _xor(rest, shake_256(label + head).digest(len(rest)))
            else:
                head = _xor(head, shake_256(label + rest).digest(32))
        return head + rest

    def encrypt(self, sector, data):
        return self._mix(sector, data, (1, 2, 3, 4))

    def decrypt(self, sector, data):
        return self._mix(sector, data, (4, 3, 2, 1))


class WithTag:
    """In place of AES-GCM: a new random nonce for every write, a keystream, and a tag of 16 bytes over
    the sector number, the nonce and the ciphertext. With `versioned` the tag covers the version too."""

    def __init__(self, versioned):
        self.key, self.versioned = secrets.token_bytes(32), versioned

    def _tag(self, sector, version, nonce, body):
        about = _place(sector, version if self.versioned else 0)
        return hmac.digest(self.key, b"tag" + about + nonce + body, "sha256")[:16]

    def _stream(self, nonce, data):
        return _xor(data, shake_256(self.key + b"stream" + nonce).digest(len(data)))

    def seal(self, sector, version, data):
        nonce = secrets.token_bytes(12)
        body = self._stream(nonce, data)
        return {"version": version, "nonce": nonce, "sealed": body + self._tag(sector, version, nonce, body)}

    def open(self, sector, record):
        """The bytes, or None when the tag does not verify at this sector."""
        body, tag = record["sealed"][:-16], record["sealed"][-16:]
        if not hmac.compare_digest(tag, self._tag(sector, record["version"], record["nonce"], body)):
            return None
        return self._stream(record["nonce"], body)


# ---------- Drawing the edits ----------

def _mixed(case):
    """The latest text with one block taken from an older version."""
    fields, edit = list(case["versions"][-1]), case["edit"]
    fields[edit["block"]] = case["versions"][edit["version"] - 1][edit["block"]]
    return fields


def read_case(case):
    """Think a case through on paper: the right answer, and seven careless ones.

    Careless: "a tag also stops an old sector", "a version number always stops an old sector", "EME2
    notices an edit, because the whole sector changes", "EME2 is like XTS for a copied block", "a
    copied block is always damage", "a copied block never matters", "an old sector always holds old text".
    """
    mode, edit, versions, store = case["mode"], case["edit"], case["versions"], case["version_store"]
    tagged = mode.startswith("AES-GCM")

    def name(fields):
        """What the owner of the key sees when these fields come back without an error."""
        if fields == versions[-1]:
            return "NO_EFFECT"
        return "SUCCEEDS_CLEANLY" if fields in versions else "CORRUPTED_UNDETECTED"

    old = versions[edit["version"] - 1] if "version" in edit else None
    if edit["kind"] == "restore_sector":
        right = "STALE_VERSION" if store == "protected" else name(old)
        return (right, "STALE_VERSION" if tagged else right, "STALE_VERSION" if store else right, right, right, right, right,
                "SUCCEEDS_CLEANLY" if right == "NO_EFFECT" else right)
    if tagged:
        return ("BAD_TAG",) * 8
    if edit["kind"] != "copy_block":
        right = "CORRUPTED_UNDETECTED"
        return right, right, right, "BAD_TAG" if mode == "EME2" else right, right, right, right, right
    if mode == "XTS-AES":
        right = name(_mixed(case))
        return right, right, right, right, right, "CORRUPTED_UNDETECTED", "NO_EFFECT", right
    right = "NO_EFFECT" if old == versions[-1] else "CORRUPTED_UNDETECTED"
    return right, right, right, "BAD_TAG" if right == "CORRUPTED_UNDETECTED" else right, name(_mixed(case)), right, right, right


def _pick(items):
    return items[secrets.randbelow(len(items))]


VALUES = [["ACCT 4417", "ACCT 9002", "ACCT 1385"], ["BALANCE 100", "BALANCE 250", "BALANCE 900"],
          ["HOLD NONE", "HOLD PART", "HOLD FULL"], ["LIMIT 50", "LIMIT 500", "LIMIT 5000"]]


def _random_versions():
    """Two to four writes. A new write changes some fields, or it writes an earlier text again."""
    versions = [[_pick(values) for values in VALUES]]
    for _ in range(1 + secrets.randbelow(3)):
        if secrets.randbelow(3) == 0:
            versions.append(list(_pick(versions)))
            continue
        fields = list(versions[-1])
        for _ in range(1 + secrets.randbelow(4)):
            place = secrets.randbelow(FIELDS)
            fields[place] = _pick(VALUES[place])
        versions.append(fields)
    return versions


def _random_case():
    mode, versions, sector = _pick(MODES), _random_versions(), secrets.randbelow(SECTORS)
    kind = _pick(["restore_sector"] * 2 + ["copy_block"] * 4 + ["flip_bit", "move_sector"])
    edit = {"kind": kind}
    if kind in ("restore_sector", "copy_block"):
        edit["version"] = 1 + secrets.randbelow(len(versions) - 1)
    if kind in ("flip_bit", "copy_block"):
        edit["block"] = secrets.randbelow(FIELDS)
    if kind == "move_sector":
        edit["from_sector"] = (sector + 1 + secrets.randbelow(SECTORS - 1)) % SECTORS
    store = _pick(["protected", "attacker"]) if mode == "AES-GCM + version" else None
    return {"mode": mode, "sector": sector, "versions": versions, "edit": edit, "version_store": store}


def _case_with(answer):
    case = _random_case()
    while read_case(case)[0] != answer:
        case = _random_case()
    return case


def allowed(answers):
    return set(answers) == set(ANSWERS) and answers.count("NO_EFFECT") >= 2 and answers.count("CORRUPTED_UNDETECTED") >= 2


def draw_cases():
    """Draw the answers first: each of the five appears, and NO_EFFECT and CORRUPTED_UNDETECTED at
    least twice. Then draw edits that have them and in which all seven careless rules are wrong somewhere."""
    while True:
        answers = [_pick(ANSWERS) for _ in range(CASES)]
        if allowed(answers):
            break
    cases = [_case_with(answer) for answer in answers]
    while True:
        right, *careless = zip(*map(read_case, cases))
        if right not in careless:
            return cases
        place = secrets.randbelow(CASES)  # change one edit and look again
        cases[place] = _case_with(answers[place])


# ---------- Running it ----------

def to_sector(fields):
    """Each field fills one block of 16 bytes. The rest of the sector is blank."""
    return "".join(field.ljust(BLOCK_BYTES) for field in fields).ljust(SECTOR_BYTES).encode()


def _edited(stored, edit, images):
    """The stored bytes after an edit inside the sector. Nothing here has a key."""
    stored, at = bytearray(stored), edit["block"] * BLOCK_BYTES
    if edit["kind"] == "flip_bit":
        stored[at + secrets.randbelow(BLOCK_BYTES)] ^= 1 << secrets.randbelow(8)
    else:
        stored[at:at + BLOCK_BYTES] = images[edit["version"] - 1][at:at + BLOCK_BYTES]
    return bytes(stored)


def run_case(case):
    """Write all versions, edit the stored bytes, and read the sector as the owner of the key does."""
    mode, sector, edit = case["mode"], case["sector"], case["edit"]
    texts = [to_sector(fields) for fields in case["versions"]]
    elsewhere = to_sector([_pick(values) for values in VALUES])
    if mode in ("XTS-AES", "EME2"):
        cipher = BlockByBlock() if mode == "XTS-AES" else WholeSector()
        images = [cipher.encrypt(sector, text) for text in texts]
        if edit["kind"] == "restore_sector":
            stored = images[edit["version"] - 1]
        elif edit["kind"] == "move_sector":
            stored = cipher.encrypt(edit["from_sector"], elsewhere)
        else:
            stored = _edited(images[-1], edit, images)
        data = cipher.decrypt(sector, stored)
    else:
        cipher = WithTag(versioned=mode == "AES-GCM + version")
        records = [cipher.seal(sector, number, text) for number, text in enumerate(texts, 1)]
        if edit["kind"] == "restore_sector":
            record = records[edit["version"] - 1]
        elif edit["kind"] == "move_sector":
            record = cipher.seal(edit["from_sector"], 1, elsewhere)
        else:
            record = {**records[-1], "sealed": _edited(records[-1]["sealed"], edit, [one["sealed"] for one in records])}
        data = cipher.open(sector, record)
        if data is None:
            return Outcome("BAD_TAG", "The tag did not verify, so the read stopped with an error and returned nothing.")
        # The version store says which version is the newest. An attacker who owns it sets it back too.
        newest = record["version"] if case["version_store"] == "attacker" else len(records)
        if cipher.versioned and record["version"] < newest:
            return Outcome("STALE_VERSION", f"The tag verified, but the record has version {record['version']} and the protected store expects version {newest}.")
    if data == texts[-1]:
        return Outcome("NO_EFFECT", "The read returned exactly the latest text, and no error.")
    if data in texts:
        return Outcome("SUCCEEDS_CLEANLY", "The read returned the complete text of an older version, and no error.")
    damaged = sum(data[at:at + 16] != texts[-1][at:at + 16] for at in range(0, SECTOR_BYTES, 16))
    return Outcome("CORRUPTED_UNDETECTED", f"The read returned a text that was never written to this sector ({damaged} of 32 blocks differ from the latest text), and no error.")


def create_game(exercise, cases=None):
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    cases = cases or draw_cases()
    return Game(RULES, Round({"cases": cases}, [f"edit {number}" for number in range(1, len(cases) + 1)],
                             lambda: [run_case(case) for case in cases]))
