import starter from '../python/starters/who_notices.py?raw';
import solution from '../python/solutions/who_notices.py?raw';
import { mountScenarioPanel } from './challenge/panel';
import { createWhoNoticesGame } from './challenge/who-notices';

export function mountSectorVaultChallenge(panel: HTMLElement): void {
  mountScenarioPanel(panel, {
    lab: 'sector-vault',
    level: 'Advanced',
    goal: 'Predict what the next read returns after an attacker has edited an encrypted sector, and whether anything notices.',
    intro:
      'The exhibits above ran each attack on its own. Here every game has eight disks with different modes, different histories and different edits. Some edits are caught, some damage the data without a word, and some bring back old data that looks perfect. You write the rule that names the outcome, and then the lab encrypts, edits and reads every sector with its real code.',
    rules:
      'Every game has 8 new edits, and each edit has its own keys. All five outcomes appear, and NO_EFFECT and CORRUPTED_UNDETECTED appear at least twice. There are 21,840 possible lists of answers and all are equally likely, so guessing wins about 1 game in 21,840. You win a game when all 8 predictions are right. An exception, a wrong return type or a timeout stops the run as an error, and an error is never counted as a win.',
    exercise: {
      id: 'who-notices',
      label: 'Who notices the edit?',
      description:
        'An attacker can read and change the stored bytes and has old images of the disk, but has no key. The attacker makes one edit to one sector. Then the owner of the key reads that sector. Your program gets the mode, the texts that were written to the sector, and the edit. It must name what the read returns.',
      inputHint:
        'Return a list of 8 words, in the order of "cases": "NO_EFFECT", "SUCCEEDS_CLEANLY", "CORRUPTED_UNDETECTED", "BAD_TAG" or "STALE_VERSION".',
      apiHint:
        'def predict(scenario) -> list[str]. Call scenario.info() with nothing between the parentheses. It returns a dictionary with "cases", a list of 8 edits. Each has "mode", "sector", "versions", "edit" and "version_store". "versions" lists the texts written to the sector, the oldest first. Each text is a list of 4 fields, and field 0 fills block 0, field 1 fills block 1, and so on. "edit" is a dictionary with "kind" and, where it applies, "block", "version" (counted from 1) or "from_sector". "version_store" is "protected" or "attacker" for the mode "AES-GCM + version", and None for the others.',
      explanation:
        'The success rate is the percentage of fresh games for which all your predictions were right. The result is about what each mode can notice after an edit. It shows no weakness of AES, and it does not say how easy it is to get write access to a real disk.',
      card: {
        construction:
          'XTS-AES encrypts each block of 16 bytes alone, with a tweak made from the sector number and the place of the block. EME2 mixes the whole sector and the sector number. AES-GCM uses a new nonce for each write, and its tag covers the nonce, the ciphertext and the sector number. The mode with a version also puts the version number under the tag and compares it with a version store.',
        game: '"flip_bit" changes one bit of the stored block. "move_sector" copies the stored sector of another place over this one. "copy_block" copies one ciphertext block of an old version over the same block of the latest version. "restore_sector" puts back a complete old sector, with its nonce and tag if it has them. NO_EFFECT means that the read returns exactly the latest text. SUCCEEDS_CLEANLY means that it returns exactly the text of an older version. CORRUPTED_UNDETECTED means that it returns a text that was never written to this sector, either noise or a readable mixture. BAD_TAG and STALE_VERSION are errors.',
        budget: 'Reading the scenario is free, and you may do it up to 8 times. You get one list of answers per game.',
        predict:
          'Suppose that an attacker puts back yesterday’s complete AES-GCM record, with its own nonce and tag. Before you run anything, decide what the read returns, and what the owner would need to know to notice it.',
        notes: [
          'Two versions can hold the same text, because an earlier text may be written again.',
          'An attacker who owns the version store sets it back to the version that is now on the disk.',
          'XTS-AES and EME2 use no random value, so the same text at the same place always gives the same ciphertext.',
          'Every game has all five outcomes, and some of them more than once.',
        ],
        links: [
          { href: 'https://doi.org/10.6028/NIST.SP.800-38E', label: 'NIST SP 800-38E, the XTS-AES mode' },
          { href: 'https://doi.org/10.1109/SP.2011.38', label: 'Memoir: why old state must be recognised' },
        ],
      },
      starter,
      solution,
      solutionTitle: 'What is checked, and how far a change reaches',
      prediction: 'Every fresh game is won: 100% success.',
      solutionExplanation:
        'The program first looks for a complete old sector. Its bytes were made with the right key for this place, so every mode accepts them and the tag verifies. Only a version store that the attacker cannot change knows that the sector is old. All other edits break the tag of AES-GCM. XTS-AES and EME2 have no tag, so the question is what text comes out. Under XTS-AES an old block brings back the old text of this one block, so the program builds the mixture and compares it with the versions. Under EME2 the old block damages the whole sector, unless the two texts are the same. A program that trusts the tag to find old sectors is wrong in every game here.',
      createGame: () => createWhoNoticesGame(),
    },
    returnShape:
      'In this lab, <code>predict(scenario)</code> returns a list of 8 words, for example <code>return ["BAD_TAG", "NO_EFFECT", "STALE_VERSION", "CORRUPTED_UNDETECTED", "BAD_TAG", "SUCCEEDS_CLEANLY", "NO_EFFECT", "CORRUPTED_UNDETECTED"]</code>.',
    classroom: {
      steps: [
        'Run the starter without changing it. Take one game and mark which edits put back a complete old sector.',
        'For each edit, write down whether a tag is checked, whether a version is checked, and your outcome.',
        'Finish the program and compare your measured success with your prediction.',
        'Change one XTS-AES case to EME2 on paper and say which outcomes change.',
        'A colleague says that adding AES-GCM to a disk also stops an attacker from putting back old sectors. Write two sentences in reply, and say where the version store must be kept.',
      ],
      handIn: 'Hand in your program, the exported results and your answers to the last two steps.',
    },
  });
}
