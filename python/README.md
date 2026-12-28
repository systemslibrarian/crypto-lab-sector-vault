# Sector Vault Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-sector-vault/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/who_notices.py` and read it. It prints the eight edits.
2. Run it. It says that a tag notices every edit, so it wins no games yet.

   ```sh
   python3 run_game.py starters/who_notices.py
   ```

3. Decide for each edit what the next read returns.

On Windows, type `py` instead of `python3`.

## The exercise

A disk stores encrypted sectors of 512 bytes. An attacker can read and write the stored bytes and has old
images of the disk, but has no key. The attacker edits one sector. Then the owner of the key reads it.
What does this read return?

`scenario.info()` returns a dictionary with one entry, `cases`, a list of eight edits. Each edit is a
dictionary and has its own disk with its own key:

| Name | Value |
| --- | --- |
| `mode` | `"XTS-AES"`, `"EME2"`, `"AES-GCM"` or `"AES-GCM + version"` |
| `sector` | the number of the sector that is edited |
| `versions` | the texts that were written to this sector, the oldest first. Each text is a list of 4 fields. |
| `edit` | what the attacker does, see below |
| `version_store` | only for `"AES-GCM + version"`: `"protected"` or `"attacker"`. For the other modes it is `None`. |

Field 0 fills block 0 of the sector, field 1 fills block 1, and so on. A block has 16 bytes. The other 28
blocks are blank. The last text in `versions` is the one that the owner expects.

| `edit["kind"]` | What the attacker does |
| --- | --- |
| `"flip_bit"` | changes one bit in block `block` of the stored ciphertext |
| `"move_sector"` | replaces the stored sector with the stored sector of number `from_sector` |
| `"copy_block"` | takes block `block` of the ciphertext of version `version`, and puts it over the same block of the stored ciphertext |
| `"restore_sector"` | replaces the stored sector with the complete stored sector of version `version`. For AES-GCM this includes the nonce and the tag. |

Versions are numbered from 1, so version 1 is `versions[0]`.

The four modes:

- `"XTS-AES"` encrypts each block alone. The sector number and the place of the block go into it.
- `"EME2"` mixes the whole sector and the sector number. Every stored byte depends on every byte of the text.
- `"AES-GCM"` uses a new random nonce for each write. A tag covers the nonce, the ciphertext and the sector
  number.
- `"AES-GCM + version"` counts the writes. The tag covers the version number as well, and a version store
  keeps the number of the newest version. If the store is `"protected"`, the attacker cannot change it. If it
  belongs to the `"attacker"`, the attacker sets it back to the version that the sector now has.

`predict(scenario)` must return a list of eight words, in the same order as `cases`:

| Outcome | Meaning |
| --- | --- |
| `"NO_EFFECT"` | the read returns exactly the latest text |
| `"SUCCEEDS_CLEANLY"` | the read returns exactly the text of an older version, and no error |
| `"CORRUPTED_UNDETECTED"` | the read returns a text that was never written to this sector, and no error. It may be noise, or a readable mixture of two versions. |
| `"BAD_TAG"` | the tag does not verify, and the read stops with an error |
| `"STALE_VERSION"` | the tag verifies, but the version store expects a newer version |

You win a game when all eight words are right. Every game has all five outcomes, and it has `"NO_EFFECT"`
and `"CORRUPTED_UNDETECTED"` at least twice. There are 21,840 possible lists and all are equally likely. You
may call `scenario.info()` up to 8 times per game.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the scenario. The
keys stay in the other process, and the sectors are written, edited and read only after your answer is in.
Your program may use 4 seconds for each game. An error, a broken rule or more time than that ends the whole
run, and the stopped game is not a win and not a loss.

## One difference from the page

The page uses the real XTS-AES, EME2 and AES-GCM. Python has no AES of its own, so this kit replaces them
with stand-ins made from HMAC-SHA-256 and SHAKE-256: a small cipher for each block of 16 bytes, one large
cipher for the whole sector, and a keystream with a nonce and a tag. The stand-ins are really run, and they
keep the properties that decide the outcome: what a changed byte can reach, what is bound to the place, and
what is checked. So the right answers are the same. The stored bytes are not.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the disk, the four modes and the edits.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: the frame of the game, the separate process and small helper functions. You do not need to
  read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This is a teaching program and nobody has audited it. Do not use it to protect real data. Real systems
should use a maintained and reviewed library.
