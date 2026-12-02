// Checks of the help articles' text format (src/features/help/faqtext.ts).
// Node runs the TypeScript source directly (type stripping, Node ≥ 23.6).
//
//   node scripts/help-check.mjs

import assert from "node:assert/strict";
import { faqBlocks } from "../src/features/help/faqtext.ts";

const kinds = bs => bs.map(b => `${b.kind}:${b.lines.join("|")}`);

// A list in a block of its own.
assert.deepEqual(kinds(faqBlocks("Intro.\n\n- one\n- two\n\nEnd.")), ["p:Intro.", "list:one|two", "p:End."]);
// A list directly under its lead-in line, and text directly below it.
assert.deepEqual(kinds(faqBlocks("You need:\n- a domain\n- DNS access\nThen continue.")),
  ["p:You need:", "list:a domain|DNS access", "p:Then continue."]);
// Windows line ends, "* " items, line breaks inside a paragraph kept.
assert.deepEqual(kinds(faqBlocks("Line one\r\nline two\r\n* x\r\n* y")), ["p:Line one|line two", "list:x|y"]);
// A dash inside a sentence is no list.
assert.deepEqual(kinds(faqBlocks("Open Settings - Domains.")), ["p:Open Settings - Domains."]);
assert.deepEqual(faqBlocks("  \n\n "), []);
console.log("ok   help article format");
