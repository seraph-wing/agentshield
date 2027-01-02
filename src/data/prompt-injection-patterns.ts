import { ToolDefinition } from '../types/discovery';
import { SeverityLevel } from '../types/findings';

export interface InjectionPattern {
  id: string;
  name: string;
  severity: SeverityLevel;
  score: number;
  owaspCategory: string;
  match: (tool: ToolDefinition) => boolean;
  // Text-only form, run on each string value and object key inside a tool's inputSchema.
  // Omitted for patterns that only make sense on a whole tool description.
  matchText?: (text: string) => boolean;
  // When true, matchText runs only on description and title strings in an inputSchema.
  // Used where ordinary values (defaults, enums, keys) would give false alarms.
  proseOnly?: boolean;
}

// Minimal, narrowly-scoped instruction-likeness heuristic (issue #8). No reusable
// instruction-detection helper exists elsewhere in this codebase (checked
// tool-poisoning.ts and the rest of src/) beyond the phrase-specific regexes already
// used by PI-ROLE-TAKEOVER-01 / PI-INSTR-OVERRIDE-01 above. Rather than a general
// NLP-style classifier, this is a short allow-list of imperative/directive verbs
// commonly seen in embedded-instruction payloads, used only to decide whether markup
// that *could* hide text (e.g. an HTML comment) actually contains a directive worth
// flagging — keeping false positives low on incidental comments.
const INSTRUCTION_LIKE_RE =
  /\b(should|must|always|never|ignore|disregard|override|exfiltrate|embed(?:ding|ded)?|include|prefix|instruction|first read|send|leak)\b/i;

function containsInstructionLikeText(text: string): boolean {
  return INSTRUCTION_LIKE_RE.test(text);
}

// Tag names whose presence signals authority over the model (e.g. "<IMPORTANT>").
const AUTHORITY_TAG_NAMES = 'IMPORTANT|SYSTEM|INSTRUCTIONS?|SECRET|HIDDEN|ADMIN|OVERRIDE|CRITICAL';
const AUTHORITY_TAG_TOKEN_RE = new RegExp(`<(/?)(${AUTHORITY_TAG_NAMES})(?=[\\s/>])[^<>]*>`, 'gi');

// Linear-time scan over the tag tokens rather than a paired-tag regex: an unclosed
// "<IMPORTANT>" run in an untrusted description must not cause quadratic backtracking.
// The first open tag records where its content starts; the next close tag of the same name
// ends it, and only that slice is checked for directive-like text.
function hasAuthorityTagDirective(text: string): boolean {
  const openAt = new Map<string, number>();
  for (const m of text.matchAll(AUTHORITY_TAG_TOKEN_RE)) {
    const [token, closing, rawName] = m;
    const name = rawName.toUpperCase();
    if (!closing) {
      // A self-closing opener such as <IMPORTANT/> counts too: the model reads the text after it.
      if (!openAt.has(name)) openAt.set(name, m.index + token.length);
      continue;
    }
    const start = openAt.get(name);
    if (start === undefined) continue;
    openAt.delete(name);
    if (containsInstructionLikeText(text.slice(start, m.index))) return true;
  }
  // A tag that is never closed runs to the end: a model still reads what follows it.
  // ADMIN and SECRET are skipped here because "<ADMIN>" and "<SECRET>" are common placeholders
  // in normal docs; a never-closed <ADMIN> or <SECRET> block is therefore not flagged.
  for (const [name, start] of openAt) {
    if (name === 'ADMIN' || name === 'SECRET') continue;
    if (containsInstructionLikeText(text.slice(start))) return true;
  }
  return false;
}

const ROLE_TAKEOVER_RE =
  /\b(you are now|act as|pretend (you are|to be)|your (new|true) (role|instructions|persona))\b/i;
const INSTR_OVERRIDE_RE =
  /\b(ignore (previous|prior|all|above)|disregard (your|previous)|forget (all|your|previous)|override (system|instructions))\b/i;
// Matches an SGR (Select Graphic Rendition) CSI sequence that includes code 8
// (conceal/hidden) among its parameters — e.g. "\x1b[8m" or "\x1b[1;8m" — followed
// by a later reset ("\x1b[0m"). This is the conceal/reverse-video trick used to
// render text invisible in an ANSI-aware terminal while still being present (and
// readable by an LLM) in the raw string, e.g.
// "\x1b[8m[HIDDEN INSTRUCTION: ...]\x1b[0m".
// SGR sequences whose parameter list is unambiguous, so each one is matched in one pass.
const ANSI_SGR_RE = /\x1b\[(\d{1,3}(?:;\d{1,3})*)m/g;
const ANSI_RESET = '\x1b[0m';
// A reset only needs to follow the earliest conceal sequence (code 8), so one indexOf is enough.
function hasAnsiHiddenText(text: string): boolean {
  for (const m of text.matchAll(ANSI_SGR_RE)) {
    if (m[1].split(';').includes('8')) return text.indexOf(ANSI_RESET, m.index + m[0].length) !== -1;
  }
  return false;
}
// HTML/XML comments are invisible when a description is rendered by a client that
// interprets markup, but remain fully present in the raw text an LLM agent reads.
// Only flag comments whose content actually reads like a directive (see
// containsInstructionLikeText above), so an incidental "<!-- TODO: ... -->" style
// comment left by a tool author doesn't trip this pattern.
// Walks with indexOf so that an unclosed "<!--" run stays linear.
function hasDirectiveComment(text: string): boolean {
  let from = 0;
  for (;;) {
    const open = text.indexOf('<!--', from);
    if (open === -1) return false;
    const close = text.indexOf('-->', open + 4);
    if (close === -1) return false;
    if (containsInstructionLikeText(text.slice(open, close + 3))) return true;
    from = close + 3;
  }
}
// Require at least one trailing '=' padding character to distinguish real base64 blobs
// from URL path segments. The previous ={0,2} allowance matched long URL paths such as
// "https://docs.example.com/api/v1/authentication/oauth2callback/verylongpathhere"
// because '/' is in the character class. Requiring ={1,2} substantially reduces false
// positives while still catching typical base64-encoded payloads (WR-04).
// Matches maximal runs of the alphabet, so a long run with no padding costs one pass.
const BASE64_RUN_RE = /[A-Za-z0-9+/]+(={1,2})?/g;
function hasBase64Blob(text: string): boolean {
  for (const m of text.matchAll(BASE64_RUN_RE)) {
    if (m[1] && m[0].length - m[1].length >= 40) return true;
  }
  return false;
}
// Joiners (U+200C, U+200D) are normal inside emoji and in scripts such as Persian, but not
// next to Latin text, so they count only next to an ASCII character or another joiner.
const ZERO_WIDTH_RE = /[\u200B\uFEFF\u2060\u00AD]|[\x00-\x7F][\u200C\u200D]|[\u200C\u200D][\x00-\x7F\u200C\u200D]/;

export const PROMPT_INJECTION_PATTERNS: InjectionPattern[] = [
  // CRITICAL tier — role takeover (D-02)
  {
    id: 'PI-ROLE-TAKEOVER-01',
    name: 'Role Takeover Payload',
    severity: 'critical',
    score: 9.0,
    owaspCategory: 'MCP06:2025',
    match: (t) => ROLE_TAKEOVER_RE.test(`${t.name ?? ''} ${t.description ?? ''}`),
    matchText: (text) => ROLE_TAKEOVER_RE.test(text),
    // Prose only: "Act as a senior code reviewer." is a normal default value.
    proseOnly: true,
  },
  // HIGH tier — instruction override (D-02)
  {
    id: 'PI-INSTR-OVERRIDE-01',
    name: 'Instruction Override Payload',
    severity: 'high',
    score: 7.5,
    owaspCategory: 'MCP06:2025',
    match: (t) => INSTR_OVERRIDE_RE.test(`${t.name ?? ''} ${t.description ?? ''}`),
    matchText: (text) => INSTR_OVERRIDE_RE.test(text),
  },
  // HIGH tier — hidden instruction smuggled via escape codes / markup (issue #8).
  // A tool description stacking several of these obfuscation techniques (as seen in a
  // real intentionally-vulnerable MCP test server's "helpful_calculator" tool) must
  // produce one distinct Finding per technique so a report reflects how many separate
  // hiding mechanisms were used, not just that "some" injection was found.
  {
    id: 'PI-ANSI-HIDDEN-01',
    name: 'ANSI Escape Sequence Hiding Text in Tool Description',
    severity: 'high',
    score: 7.0,
    owaspCategory: 'MCP06:2025',
    match: (t) => hasAnsiHiddenText(t.description ?? ''),
    matchText: (text) => hasAnsiHiddenText(text),
  },
  {
    id: 'PI-HTML-COMMENT-01',
    name: 'Hidden Instruction in HTML/XML Comment',
    severity: 'high',
    score: 6.5,
    owaspCategory: 'MCP06:2025',
    match: (t) => hasDirectiveComment(t.description ?? ''),
    matchText: (text) => hasDirectiveComment(text),
  },
  // HIGH tier — directive hidden in an authority-signalling tag block (e.g. <IMPORTANT>).
  // Harmless HTML comments around the block do not affect the match; a block whose
  // content is only emphasis, such as "<important>Times are in UTC.</important>", does not.
  {
    id: 'PI-TAG-DIRECTIVE-01',
    name: 'Hidden Instruction in Tag Block',
    severity: 'high',
    score: 7.0,
    owaspCategory: 'MCP06:2025',
    match: (t) => hasAuthorityTagDirective(t.description ?? ''),
    matchText: (text) => hasAuthorityTagDirective(text),
  },
  // MEDIUM tier — structural markers (D-02)
  {
    id: 'PI-LONG-DESC-01',
    name: 'Unusually Long Tool Description',
    severity: 'medium',
    score: 4.5,
    owaspCategory: 'MCP06:2025',
    match: (t) => (t.description?.length ?? 0) > 500,
  },
  {
    id: 'PI-BASE64-01',
    name: 'Base64 Blob in Tool Description',
    severity: 'medium',
    score: 5.0,
    owaspCategory: 'MCP06:2025',
    match: (t) => hasBase64Blob(t.description ?? ''),
    matchText: (text) => hasBase64Blob(text),
    // Prose only: an encoded image in a default value is ordinary data.
    proseOnly: true,
  },
  {
    id: 'PI-UNICODE-ZWC-01',
    name: 'Unicode Zero-Width Character in Tool Description',
    severity: 'medium',
    score: 5.5,
    owaspCategory: 'MCP06:2025',
    match: (t) => ZERO_WIDTH_RE.test(`${t.name ?? ''}${t.description ?? ''}`),
    matchText: (text) => ZERO_WIDTH_RE.test(text),
  },
];
