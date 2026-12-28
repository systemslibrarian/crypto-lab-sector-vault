"""Checks for the take-home kit. Run from the kit's folder: python3 -m unittest discover -s tests"""

import json
import unittest
from collections import Counter
from itertools import product

from kit_checks import ROOT, FrameChecks, oracle, run_game

EDITS = json.loads((ROOT / "fixtures" / "edits.json").read_text(encoding="utf-8"))["cases"]


class SectorVaultTests(FrameChecks, unittest.TestCase):
    EXERCISE = "who-notices"
    SOLUTION = STARTER = "who_notices.py"
    # This program thinks that a valid tag also shows that a sector is current.
    CONTROL = ('if case["version_store"] == "protected":', "if has_tag:")
    WRONG_ITEMS = (True, 1, "bad_tag", "", None, ["BAD_TAG"])

    def wrong(self, answer):
        return "BAD_TAG" if answer != "BAD_TAG" else "NO_EFFECT"

    def test_edits_worked_out_by_hand_are_reproduced(self):
        cases, right = [one["case"] for one in EDITS], [one["answer"] for one in EDITS]
        for one in EDITS:
            with self.subTest(one["why"]):
                self.assertEqual(oracle.run_case(one["case"]).answer, one["answer"])
                self.assertEqual(oracle.read_case(one["case"])[0], one["answer"])
        game = oracle.create_game(self.EXERCISE, cases)
        self.assertEqual(self.program()(run_game.open_oracle(game)[0]), right)

    def test_every_game_has_all_five_outcomes_and_catches_every_careless_rule(self):
        seen = Counter()
        for _ in range(120):
            cases = oracle.draw_cases()
            right, *careless = zip(*map(oracle.read_case, cases))
            self.assertTrue(oracle.allowed(right))
            self.assertNotIn(right, careless)
            seen.update(right)
            for case in cases:
                versions, edit = case["versions"], case["edit"]
                self.assertTrue(2 <= len(versions) <= 4 and all(len(fields) == 4 for fields in versions))
                self.assertTrue(all(len(field) <= 16 for fields in versions for field in fields))
                self.assertLess(edit.get("version", 1), len(versions))
                self.assertNotEqual(edit.get("from_sector"), case["sector"])
                self.assertEqual(case["version_store"] in ("protected", "attacker"), case["mode"] == "AES-GCM + version")
        # In 120 games NO_EFFECT and CORRUPTED_UNDETECTED come about 280 times, the others about 135 times.
        self.assertTrue(all(80 < count < 360 for count in seen.values()), seen)

    def test_the_number_of_possible_lists(self):
        self.assertEqual(sum(map(oracle.allowed, product(oracle.ANSWERS, repeat=8))), 21840)

    def test_the_paper_answer_and_the_real_read_agree(self):
        for _ in range(30):
            for case in oracle.draw_cases():
                self.assertEqual(oracle.run_case(case).answer, oracle.read_case(case)[0], case)

    def test_the_stand_ins_behave_like_the_modes_that_they_replace(self):
        text = oracle.to_sector(["ACCT 4417", "BALANCE 100", "HOLD NONE", "LIMIT 50"])
        self.assertEqual(len(text), 512)
        damaged = {}
        for cipher in (oracle.BlockByBlock(), oracle.WholeSector()):
            stored = bytearray(cipher.encrypt(3, text))
            self.assertEqual(cipher.decrypt(3, bytes(stored)), text)
            self.assertNotEqual(cipher.decrypt(4, bytes(stored)), text)
            stored[20] ^= 1
            back = cipher.decrypt(3, bytes(stored))
            damaged[type(cipher).__name__] = [at // 16 for at in range(0, 512, 16) if back[at:at + 16] != text[at:at + 16]]
        self.assertEqual(damaged, {"BlockByBlock": [1], "WholeSector": list(range(32))})
        for versioned in (False, True):
            cipher = oracle.WithTag(versioned)
            record = cipher.seal(3, 1, text)
            self.assertEqual(cipher.open(3, record), text)
            self.assertIsNone(cipher.open(4, record))
            self.assertEqual(cipher.open(3, {**record, "version": 2}), None if versioned else text)


if __name__ == "__main__":
    unittest.main()
