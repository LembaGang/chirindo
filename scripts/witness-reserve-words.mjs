#!/usr/bin/env node
// The reserve key of Headless Oracle's witness, kept as 24 words instead of a file.
//
//   node witness-reserve-words.mjs new                      makes the key and shows its words
//   node witness-reserve-words.mjs check sha256:<hex>       are the words that I kept the right ones?
//   node witness-reserve-words.mjs recover sha256:<hex> | <what takes the key on its input>
//
// It writes no file, uses no clipboard and no network, and shows the words only on a screen of its own
// that is gone afterwards. "new" gives its sha256: line, the pledge for src/witness-log/pins.ts
// (docs/spec/witness-log-1.md section 6), only after the words were typed back from where they are kept.
//
// The 24 words are the key's 32 bytes and 8 bits of checksum in the way of BIP-39, with its English
// list (bitcoin/bips, bip-0039/english.txt, MIT). They are no wallet: nothing is derived from them.
// Four letters of a word are enough, and "?" stands for one that can't be read. With the sha256: line
// "check" and "recover" also find one wrong or unreadable word, or two that changed places.

import { createHash, createPrivateKey, createPublicKey, randomBytes } from "node:crypto";
import { fstatSync, realpathSync } from "node:fs";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";

const sha256 = (b) => createHash("sha256").update(b).digest();

export const WORDS = `
abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid
acoustic acquire across act action actor actress actual adapt add addict address adjust admit adult advance advice
aerobic affair afford afraid again age agent agree ahead aim air airport aisle alarm album alcohol alert alien all
alley allow almost alone alpha already also alter always amateur amazing among amount amused analyst anchor ancient
anger angle angry animal ankle announce annual another answer antenna antique anxiety any apart apology appear apple
approve april arch arctic area arena argue arm armed armor army around arrange arrest arrive arrow art artefact artist
artwork ask aspect assault asset assist assume asthma athlete atom attack attend attitude attract auction audit august
aunt author auto autumn average avocado avoid awake aware away awesome awful awkward axis baby bachelor bacon badge
bag balance balcony ball bamboo banana banner bar barely bargain barrel base basic basket battle beach bean beauty
because become beef before begin behave behind believe below belt bench benefit best betray better between beyond
bicycle bid bike bind biology bird birth bitter black blade blame blanket blast bleak bless blind blood blossom blouse
blue blur blush board boat body boil bomb bone bonus book boost border boring borrow boss bottom bounce box boy
bracket brain brand brass brave bread breeze brick bridge brief bright bring brisk broccoli broken bronze broom
brother brown brush bubble buddy budget buffalo build bulb bulk bullet bundle bunker burden burger burst bus business
busy butter buyer buzz cabbage cabin cable cactus cage cake call calm camera camp can canal cancel candy cannon canoe
canvas canyon capable capital captain car carbon card cargo carpet carry cart case cash casino castle casual cat
catalog catch category cattle caught cause caution cave ceiling celery cement census century cereal certain chair
chalk champion change chaos chapter charge chase chat cheap check cheese chef cherry chest chicken chief child chimney
choice choose chronic chuckle chunk churn cigar cinnamon circle citizen city civil claim clap clarify claw clay clean
clerk clever click client cliff climb clinic clip clock clog close cloth cloud clown club clump cluster clutch coach
coast coconut code coffee coil coin collect color column combine come comfort comic common company concert conduct
confirm congress connect consider control convince cook cool copper copy coral core corn correct cost cotton couch
country couple course cousin cover coyote crack cradle craft cram crane crash crater crawl crazy cream credit creek
crew cricket crime crisp critic crop cross crouch crowd crucial cruel cruise crumble crunch crush cry crystal cube
culture cup cupboard curious current curtain curve cushion custom cute cycle dad damage damp dance danger daring dash
daughter dawn day deal debate debris decade december decide decline decorate decrease deer defense define defy degree
delay deliver demand demise denial dentist deny depart depend deposit depth deputy derive describe desert design desk
despair destroy detail detect develop device devote diagram dial diamond diary dice diesel diet differ digital dignity
dilemma dinner dinosaur direct dirt disagree discover disease dish dismiss disorder display distance divert divide
divorce dizzy doctor document dog doll dolphin domain donate donkey donor door dose double dove draft dragon drama
drastic draw dream dress drift drill drink drip drive drop drum dry duck dumb dune during dust dutch duty dwarf
dynamic eager eagle early earn earth easily east easy echo ecology economy edge edit educate effort egg eight either
elbow elder electric elegant element elephant elevator elite else embark embody embrace emerge emotion employ empower
empty enable enact end endless endorse enemy energy enforce engage engine enhance enjoy enlist enough enrich enroll
ensure enter entire entry envelope episode equal equip era erase erode erosion error erupt escape essay essence estate
eternal ethics evidence evil evoke evolve exact example excess exchange excite exclude excuse execute exercise exhaust
exhibit exile exist exit exotic expand expect expire explain expose express extend extra eye eyebrow fabric face
faculty fade faint faith fall false fame family famous fan fancy fantasy farm fashion fat fatal father fatigue fault
favorite feature february federal fee feed feel female fence festival fetch fever few fiber fiction field figure file
film filter final find fine finger finish fire firm first fiscal fish fit fitness fix flag flame flash flat flavor
flee flight flip float flock floor flower fluid flush fly foam focus fog foil fold follow food foot force forest
forget fork fortune forum forward fossil foster found fox fragile frame frequent fresh friend fringe frog front frost
frown frozen fruit fuel fun funny furnace fury future gadget gain galaxy gallery game gap garage garbage garden garlic
garment gas gasp gate gather gauge gaze general genius genre gentle genuine gesture ghost giant gift giggle ginger
giraffe girl give glad glance glare glass glide glimpse globe gloom glory glove glow glue goat goddess gold good goose
gorilla gospel gossip govern gown grab grace grain grant grape grass gravity great green grid grief grit grocery group
grow grunt guard guess guide guilt guitar gun gym habit hair half hammer hamster hand happy harbor hard harsh harvest
hat have hawk hazard head health heart heavy hedgehog height hello helmet help hen hero hidden high hill hint hip hire
history hobby hockey hold hole holiday hollow home honey hood hope horn horror horse hospital host hotel hour hover
hub huge human humble humor hundred hungry hunt hurdle hurry hurt husband hybrid ice icon idea identify idle ignore
ill illegal illness image imitate immense immune impact impose improve impulse inch include income increase index
indicate indoor industry infant inflict inform inhale inherit initial inject injury inmate inner innocent input
inquiry insane insect inside inspire install intact interest into invest invite involve iron island isolate issue item
ivory jacket jaguar jar jazz jealous jeans jelly jewel job join joke journey joy judge juice jump jungle junior junk
just kangaroo keen keep ketchup key kick kid kidney kind kingdom kiss kit kitchen kite kitten kiwi knee knife knock
know lab label labor ladder lady lake lamp language laptop large later latin laugh laundry lava law lawn lawsuit layer
lazy leader leaf learn leave lecture left leg legal legend leisure lemon lend length lens leopard lesson letter level
liar liberty library license life lift light like limb limit link lion liquid list little live lizard load loan
lobster local lock logic lonely long loop lottery loud lounge love loyal lucky luggage lumber lunar lunch luxury
lyrics machine mad magic magnet maid mail main major make mammal man manage mandate mango mansion manual maple marble
march margin marine market marriage mask mass master match material math matrix matter maximum maze meadow mean
measure meat mechanic medal media melody melt member memory mention menu mercy merge merit merry mesh message metal
method middle midnight milk million mimic mind minimum minor minute miracle mirror misery miss mistake mix mixed
mixture mobile model modify mom moment monitor monkey monster month moon moral more morning mosquito mother motion
motor mountain mouse move movie much muffin mule multiply muscle museum mushroom music must mutual myself mystery myth
naive name napkin narrow nasty nation nature near neck need negative neglect neither nephew nerve nest net network
neutral never news next nice night noble noise nominee noodle normal north nose notable note nothing notice novel now
nuclear number nurse nut oak obey object oblige obscure observe obtain obvious occur ocean october odor off offer
office often oil okay old olive olympic omit once one onion online only open opera opinion oppose option orange orbit
orchard order ordinary organ orient original orphan ostrich other outdoor outer output outside oval oven over own
owner oxygen oyster ozone pact paddle page pair palace palm panda panel panic panther paper parade parent park parrot
party pass patch path patient patrol pattern pause pave payment peace peanut pear peasant pelican pen penalty pencil
people pepper perfect permit person pet phone photo phrase physical piano picnic picture piece pig pigeon pill pilot
pink pioneer pipe pistol pitch pizza place planet plastic plate play please pledge pluck plug plunge poem poet point
polar pole police pond pony pool popular portion position possible post potato pottery poverty powder power practice
praise predict prefer prepare present pretty prevent price pride primary print priority prison private prize problem
process produce profit program project promote proof property prosper protect proud provide public pudding pull pulp
pulse pumpkin punch pupil puppy purchase purity purpose purse push put puzzle pyramid quality quantum quarter question
quick quit quiz quote rabbit raccoon race rack radar radio rail rain raise rally ramp ranch random range rapid rare
rate rather raven raw razor ready real reason rebel rebuild recall receive recipe record recycle reduce reflect reform
refuse region regret regular reject relax release relief rely remain remember remind remove render renew rent reopen
repair repeat replace report require rescue resemble resist resource response result retire retreat return reunion
reveal review reward rhythm rib ribbon rice rich ride ridge rifle right rigid ring riot ripple risk ritual rival river
road roast robot robust rocket romance roof rookie room rose rotate rough round route royal rubber rude rug rule run
runway rural sad saddle sadness safe sail salad salmon salon salt salute same sample sand satisfy satoshi sauce
sausage save say scale scan scare scatter scene scheme school science scissors scorpion scout scrap screen script
scrub sea search season seat second secret section security seed seek segment select sell seminar senior sense
sentence series service session settle setup seven shadow shaft shallow share shed shell sheriff shield shift shine
ship shiver shock shoe shoot shop short shoulder shove shrimp shrug shuffle shy sibling sick side siege sight sign
silent silk silly silver similar simple since sing siren sister situate six size skate sketch ski skill skin skirt
skull slab slam sleep slender slice slide slight slim slogan slot slow slush small smart smile smoke smooth snack
snake snap sniff snow soap soccer social sock soda soft solar soldier solid solution solve someone song soon sorry
sort soul sound soup source south space spare spatial spawn speak special speed spell spend sphere spice spider spike
spin spirit split spoil sponsor spoon sport spot spray spread spring spy square squeeze squirrel stable stadium staff
stage stairs stamp stand start state stay steak steel stem step stereo stick still sting stock stomach stone stool
story stove strategy street strike strong struggle student stuff stumble style subject submit subway success such
sudden suffer sugar suggest suit summer sun sunny sunset super supply supreme sure surface surge surprise surround
survey suspect sustain swallow swamp swap swarm swear sweet swift swim swing switch sword symbol symptom syrup system
table tackle tag tail talent talk tank tape target task taste tattoo taxi teach team tell ten tenant tennis tent term
test text thank that theme then theory there they thing this thought three thrive throw thumb thunder ticket tide
tiger tilt timber time tiny tip tired tissue title toast tobacco today toddler toe together toilet token tomato
tomorrow tone tongue tonight tool tooth top topic topple torch tornado tortoise toss total tourist toward tower town
toy track trade traffic tragic train transfer trap trash travel tray treat tree trend trial tribe trick trigger trim
trip trophy trouble truck true truly trumpet trust truth try tube tuition tumble tuna tunnel turkey turn turtle twelve
twenty twice twin twist two type typical ugly umbrella unable unaware uncle uncover under undo unfair unfold unhappy
uniform unique unit universe unknown unlock until unusual unveil update upgrade uphold upon upper upset urban urge
usage use used useful useless usual utility vacant vacuum vague valid valley valve van vanish vapor various vast vault
vehicle velvet vendor venture venue verb verify version very vessel veteran viable vibrant vicious victory video view
village vintage violin virtual virus visa visit visual vital vivid vocal voice void volcano volume vote voyage wage
wagon wait walk wall walnut want warfare warm warrior wash wasp waste water wave way wealth weapon wear weasel weather
web wedding weekend weird welcome west wet whale what wheat wheel when where whip whisper wide width wife wild will
win window wine wing wink winner winter wire wisdom wise wish witness wolf woman wonder wood wool word work world
worry worth wrap wreck wrestle wrist write wrong yard year yellow you young youth zebra zero zone zoo
`.trim().split(/\s+/);
const LIST_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda";
if (sha256(WORDS.join("\n") + "\n").toString("hex") !== LIST_SHA256) throw new Error("the word list isn't the standard one: get this script again");

/** The public half of the key, as hex. */
export function publicOf(key) {
  const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), key]);
  const { x } = createPublicKey(createPrivateKey({ key: der, format: "der", type: "pkcs8" })).export({ format: "jwk" });
  return Buffer.from(x, "base64url").toString("hex");
}

/** The pledge: the SHA-256 of the public key. */
export const pledgeOf = (key) => `sha256:${sha256(Buffer.from(publicOf(key), "hex")).toString("hex")}`;

export function wordsOf(key) {
  const bits = [...key, sha256(key)[0]].map((b) => b.toString(2).padStart(8, "0")).join("");
  return bits.match(/.{11}/g).map((b) => WORDS[parseInt(b, 2)]);
}

/** The 32 bytes behind 24 numbers of words, or null if the checksum says that one is wrong. */
function keyOf(numbers) {
  const bits = numbers.map((n) => n.toString(2).padStart(11, "0")).join("").match(/.{8}/g).map((b) => parseInt(b, 2));
  const key = Buffer.from(bits.slice(0, 32));
  return sha256(key)[0] === bits[32] ? key : null;
}

/** A word as somebody types it: its number, "?" for one that can't be read, or null if the list has none like it. */
export function readWord(typed) {
  if (typed === "?") return "?";
  const t = typed.toLowerCase().replace(/[.):!]+$/, "");
  if (!/^[a-z]+$/.test(t)) return null;
  const n = WORDS.findIndex((w) => w === t || (t.length >= 4 && w.slice(0, 4) === t.slice(0, 4))); // no two begin with the same four
  return n === -1 ? null : n;
}

const put = (list, at, value) => list.map((v, i) => (i === at ? value : v));

/** What somebody pasted or typed on one line, without numbers such as "7." or "7)" in front of the words. */
export const split = (line) => line.trim().split(/[\s,;]+/).map((t) => t.replace(/^\d+[.):]?(?=\D|$)/, "")).filter((t) => t !== "");

/**
 * The key that was meant, from 24 numbers of words or 64 hex characters, and the pledge it must have.
 * With one mistake in it (a wrong or unreadable word or character, or two words that changed places)
 * it is found too, and `fix` says what was wrong. Never a key with another pledge.
 */
export function find(entered, pledge) {
  const right = (key) => key !== null && pledgeOf(key) === pledge;
  if (typeof entered === "string") {
    if (right(Buffer.from(entered, "hex"))) return { key: Buffer.from(entered, "hex"), fix: null };
    for (let i = 0; i < 64; i++) for (const c of "0123456789abcdef") {
      const key = Buffer.from(entered.slice(0, i) + c + entered.slice(i + 1), "hex");
      if (right(key)) return { key, fix: `character ${i + 1} is ${c}` };
    }
    return null;
  }
  const unread = entered.flatMap((n, i) => (n === "?" ? [i] : []));
  if (unread.length > 1) return null;
  if (unread.length === 0 && right(keyOf(entered))) return { key: keyOf(entered), fix: null };
  for (const i of unread.length ? unread : entered.keys()) for (let n = 0; n < 2048; n++) {
    const key = keyOf(put(entered, i, n));
    if (right(key)) return { key, fix: `word ${i + 1} is "${WORDS[n]}"` };
  }
  if (unread.length === 0) for (let i = 0; i < 24; i++) for (let j = i + 1; j < 24; j++) {
    const key = keyOf(put(put(entered, i, entered[j]), j, entered[i]));
    if (right(key)) return { key, fix: `words ${i + 1} and ${j + 1} have changed places` };
  }
  return null;
}

// ---------------------------------------------------------------------------------------------------

const tty = process.stderr; // everything that is shown goes here, so that "recover" can hand on the key alone
let apart = false;
const openScreen = () => { apart = true; tty.write("\x1b[?1049h\x1b[2J\x1b[H"); };
const closeScreen = () => { if (apart) tty.write("\x1b[2J\x1b[3J\x1b[H\x1b[?1049l"); apart = false; };
const clear = () => tty.write("\x1b[2J\x1b[H");
const say = (text = "") => tty.write(`${text}\n`);
function stop(why, code = 2) {
  closeScreen();
  say(why);
  process.exit(code);
}

/** Lines as they are typed. Closing the input or Ctrl+C ends everything. */
function keyboard() {
  const rl = createInterface({ input: process.stdin, output: tty, terminal: true, historySize: 0 });
  const waiting = [], ready = [];
  rl.on("line", (l) => (waiting.length ? waiting.shift()(l) : ready.push(l)));
  rl.on("SIGINT", () => stop("Stopped. Nothing was kept."));
  rl.on("SIGTSTP", () => {}); // Ctrl+Z would leave the words standing
  rl.on("close", () => stop("Stopped. Nothing was kept."));
  return (prompt) => new Promise((done) => {
    rl.setPrompt(prompt);
    rl.prompt();
    if (ready.length) done(ready.shift());
    else waiting.push(done);
  });
}

async function makeNew(ask) {
  clear();
  say("In a moment this window shows the 24 words of the reserve key, for you to write on paper.\n");
  say("First close Claude, Chrome and every other AI app on this computer, and end any screen sharing:");
  say("whatever sees this screen while the words are on it has the key. You need a pen and one sheet of paper.\n");
  // A word, so that an Enter pressed too early doesn't bring the 24 words up.
  while ((await ask('When everything else is closed, type "ready" and press Enter. ')).trim().toLowerCase() !== "ready");
  const key = randomBytes(32), words = wordsOf(key), line = pledgeOf(key);
  const show = async () => {
    clear();
    say("These 24 words are the reserve key. Write them on paper, with their numbers.\n");
    for (let i = 0; i < 8; i++) say([0, 8, 16].map((c) => `${String(i + c + 1).padStart(4)}. ${words[i + c].padEnd(12)}`).join(""));
    say("\nBy hand only: no photo, no copy and paste, and show them to nobody, also to no AI.");
    await ask("When all 24 are on the paper, press Enter. ");
    clear();
    say("Now type the words from the paper. The first four letters of each are enough.");
    say('To see the words once more, type "show".\n');
  };
  await show();
  for (let i = 0; i < 24; ) {
    const given = split(await ask(`Word ${i + 1} of 24: `));
    if (given.length === 1 && given[0].toLowerCase() === "show") { await show(); i = 0; continue; }
    for (const t of given) {
      if (i < 24 && WORDS[readWord(t)] === words[i]) { i++; continue; }
      say(`That isn't word ${Math.min(i + 1, 24)}. Look at the paper: if it is wrong there, type "show" and correct it.`);
      break;
    }
  }
  closeScreen();
  say("The words on the paper are right. Two things are left:\n");
  say(`1. Write this on the same paper: HO witness reserve key, ${new Date().toISOString().slice(0, 10)}, ${line.slice(7, 15)}. No crypto wallet.`);
  say("2. Send this line to Claude. It is not secret:\n");
  say(`${line}\n`);
  say("Then close this window. The words can't be shown again. If you run this again, it makes another key,");
  say("and this paper is worth nothing for that one.");
}

async function enter(ask, pledge) {
  for (;;) {
    clear();
    say('Type the 24 words from where you keep them. The first four letters are enough, and "?" stands for');
    say("one word that you can't read. (A key of 64 characters works too.)\n");
    let entered = [];
    while (Array.isArray(entered) && entered.length < 24) {
      const line = (await ask(`Word ${entered.length + 1} of 24: `)).trim();
      if (entered.length === 0 && /^[0-9a-f]{64}$/i.test(line)) { entered = line.toLowerCase(); break; }
      for (const t of split(line)) {
        const n = readWord(t);
        if (n === null || entered.length === 24) {
          say(n === null ? `Word ${entered.length + 1}: the list has no such word. Type it again.` : "Those were more than 24 words. The first 24 count.");
          break;
        }
        entered.push(n);
      }
    }
    const found = find(entered, pledge);
    if (found) return found;
    const other = Array.isArray(entered) && !entered.includes("?") ? keyOf(entered) : null;
    say(other ? `\nThese 24 words fit together, but they are another key: ${pledgeOf(other)}\nIs it the right paper, and the right sha256: line?`
      : "\nThis isn't the key that belongs to the sha256: line, and more than one thing is wrong with it.");
    await ask("Press Enter to type it again, or Ctrl+C to stop. ");
  }
}

// A help against mistakes, no wall: a program that sees the screen can't be told from here.
const AGENTS = ["CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "AI_AGENT", "CODEX_SANDBOX", "CODEX_CI", "GEMINI_CLI", "CURSOR_AGENT", "CURSOR_TRACE_ID"];

async function main(args) {
  const [what, pledge] = args;
  const own = "Open PowerShell yourself (Start, type PowerShell, Enter) and run it there.";
  if (AGENTS.some((name) => process.env[name]) || process.env.TERM_PROGRAM === "vscode") stop(`This must not run inside an AI session or an editor: it would read the key. ${own}`);
  if (!(what === "new" && args.length === 1) && !(["check", "recover"].includes(what) && args.length === 2 && /^sha256:[0-9a-f]{64}$/.test(pledge))) {
    stop("Usage: node witness-reserve-words.mjs new | check sha256:<64 hex> | recover sha256:<64 hex>");
  }
  if (!process.stdin.isTTY || !tty.isTTY || (what !== "recover" && !process.stdout.isTTY)) stop(`This needs a window with a keyboard, so that nothing else reads the key. ${own}`);
  if (what === "recover" && (process.stdout.isTTY || fstatSync(1).isFile())) stop('"recover" gives out the private key, so it never shows it or writes it to a file: send it on with a pipe, as OPERATOR_RUNBOOK.md section 12 says. To try your words, use "check".');
  process.on("exit", closeScreen);
  for (const signal of ["SIGINT", "SIGTERM", "SIGHUP", "SIGBREAK"]) if (signal !== "SIGBREAK" || process.platform === "win32") process.on(signal, () => stop("Stopped. Nothing was kept."));
  process.stdout.on("error", () => stop("What was to take the key has stopped, so the key was not handed on."));
  openScreen();
  const ask = keyboard();
  if (what === "new") await makeNew(ask);
  else {
    const { key, fix } = await enter(ask, pledge);
    const wrong = fix ? `There was one mistake: ${fix}.` : "";
    if (fix) {
      say(`\n${wrong} Correct it where you keep the key.`);
      const [, n, word] = /^word (\d+) is "(.+)"$/.exec(fix) ?? [];
      if (word) while (WORDS[readWord(split(await ask(`Then type word ${n} from there: `))[0] ?? "")] !== word) say(`That isn't "${word}".`);
      else await ask("Then press Enter. ");
    }
    closeScreen();
    if (what === "check") say(`${fix ? "The key is the right one, after one correction." : "Right: this is the key that belongs to that line."} Now close this window.`);
    else {
      await new Promise((done) => process.stdout.write(key.toString("hex"), done));
      say(`Right: this is the key that belongs to that line${fix ? ", after one correction" : ""}. It was handed on, and it is stored only if`);
      say("what took it now says so (wrangler: \"Success! Uploaded secret\"). Its public half, to_key in WITNESS_KEY_CHANGE:");
      say(publicOf(key));
    }
  }
  process.exit(0);
}

if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) await main(process.argv.slice(2));
