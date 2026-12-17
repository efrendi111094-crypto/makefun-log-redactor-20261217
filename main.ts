// Log Veil: redact keys, emails, then cards, in that exact order.
// The brief's three regexes are
//   /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g
//   /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g
//   /\b(?:\d{4}[- ]?){3}\d{4}\b/g
// Keys and cards keep their regex (the card one spelled out digit by
// digit, which V8 runs faster). The email regex is the slow one: it
// backtracks over every long token with no '@' in it. So emails use the
// scanner below, which jumps from '@' to '@' with native indexOf and
// only ever inspects the characters around one. Text is handled as
// latin1, so each byte is one code unit: non-ASCII bytes are never part
// of a match and pass through unchanged, byte for byte.
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

const isAlnum = (c) =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
const isLetter = (c) => (c >= 65 && c <= 90) || (c >= 97 && c <= 122);

// Emails, exactly as the regex reads them. Each match owns the '@'
// inside it, so '@' signs are tried in order. The local part is the
// maximal run of local characters ending at the '@', clamped to the
// end of the previous match (where the regex search resumes). The
// domain is the maximal run of domain characters after the '@'; the
// regex's greedy backtracking picks the rightmost dot that still has
// two letters after it and at least one domain character before it,
// and the match ends after those letters.
function redactEmails(t) {
  const n = t.length;
  const parts = [];
  let last = 0;
  let at = t.indexOf('@');
  while (at >= 0) {
    let s = at;
    while (s > last) {
      const c = t.charCodeAt(s - 1);
      if (!isAlnum(c) && c !== 46 && c !== 95 && c !== 37 && c !== 43 && c !== 45) break;
      s--;
    }
    if (s === at) {
      at = t.indexOf('@', at + 1);
      continue;
    }
    let j = at + 1;
    let dot = -1;
    while (j < n) {
      const c = t.charCodeAt(j);
      if (!isAlnum(c) && c !== 46 && c !== 45) break;
      if (
        c === 46 &&
        j > at + 1 &&
        j + 2 < n &&
        isLetter(t.charCodeAt(j + 1)) &&
        isLetter(t.charCodeAt(j + 2))
      ) {
        dot = j;
      }
      j++;
    }
    if (dot < 0) {
      at = t.indexOf('@', j);
      continue;
    }
    let e = dot + 1;
    while (e < n && isLetter(t.charCodeAt(e))) e++;
    parts.push(t.slice(last, s), '[EMAIL]');
    last = e;
    at = t.indexOf('@', e);
  }
  parts.push(t.slice(last));
  return parts.join('');
}

const name = readdirSync('/input')[0];
const text = readFileSync('/input/' + name, 'latin1');
const clean = redactEmails(
  text.replace(/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g, '[KEY]'),
).replace(/\b\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d\b/g, '[CARD]');
writeFileSync(
  '/output/' + (name.endsWith('.in') ? name.slice(0, -3) + '.out' : name + '.out'),
  clean,
  'latin1',
);
