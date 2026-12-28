/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/who-notices.ts';
export const testFile = 'src/challenge';

const frame = 'src/challenge/scenario-game.ts';
const byHand = "reproduces every edit that was worked out by hand, with the real ciphers";

export const mutations = [
  // The win and lose check.
  { name: 'a game with a wrong prediction is won', owner: 'is won only when every prediction is right', file: frame,
    before: 'won: right === cases.length',
    after: 'won: right >= cases.length - 1' },
  { name: 'a wrong prediction counts as right', owner: "is won in fresh games by the right rules, and never by a rule that lets the tag stop an old sector",
    before: "prediction === answer,",
    after: "prediction !== answer," },
  // The lab's own outcome.
  { name: "the attacker's version store is protected after all", owner: byHand,
    before: "version_store === 'attacker' ? opened.version : newest.version",
    after: "newest.version" },
  { name: "the copied block comes from the latest version", owner: byHand,
    before: "volume.history(sector)[edit.version! - 1]!.ciphertext",
    after: "volume.history(sector)[versions.length - 1]!.ciphertext" },
  { name: "EME2 decrypts the image before the edit", owner: byHand,
    before: "cipher.decrypt(ad, stored)",
    after: "cipher.decrypt(ad, images[images.length - 1]!)" },
];
