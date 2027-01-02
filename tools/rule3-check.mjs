#!/usr/bin/env node
// Rule 3 check: a plugin never reads a game-class member directly.
//
//   node rule3-check.mjs --plugin <name> --sdk <Game-SDK Client\SDK dir> --source <dir>...
//        [--allow <rule3-allow.json>] [--mode auto|enforce|report] [--json <out.json>]
//
// Every game value goes through the loader by name (SR_FIELD, SR_BITFIELD,
// SR_SIZE_CHECK, native rows). This flags, outside the loader's lookup helpers:
//   member    `->m` or `.m` where the member is declared on a game SDK class or struct
//   suspect   `->m` or `.m` on a receiver this scan could not type, where `m` is
//             declared only on game classes (a call result, an `auto` it could not follow)
//   sizeof    sizeof or alignof of a game type, and offsetof(game type, m)
//   stride    TArray, TSet, TMap or TSparseArray of a game struct held by value
//   byvalue   a game struct held, copied or passed by value
//   overlay   reinterpret_cast or a C cast of memory to a struct the plugin declares itself
//   offset    pointer arithmetic with a hex constant, a hard address, a named offset constant
//   params    a game parameters struct (Params::X) declared as a local and passed by address
//             to ProcessEvent or a ProcessEvent-style call in a function that never checks
//             the live ParmsSize (see findParamsCalls)
//   pattern   a hex byte pattern passed to a raw scan helper with no version map key.
//             REPORT ONLY: never a finding, never in the allow file, never changes the exit code
// sizeof, stride and byvalue of a struct are not flagged when the plugin lists
// SR_SIZE_CHECK(thatStruct): the loader checks the size on the running build.
// A stride is also not flagged at a site that steps by the live size of its
// struct (`auto spec = SR_SIZE(thatStruct)`): the array variable is only ever
// passed to PluginMap::ElementAt(..., spec), asked its Num(), or read in a statement
// that multiplies by spec.resolvedSize. Any other use of it (arr[i], GetData() + i),
// or a mention with no such use, stays flagged wherever else the file steps live.
// sizeof of the struct stays flagged.
//
// How it knows what is a game type: it indexes the Game-SDK's Dumper-7 headers
// (members with their types, methods with their return types, base classes,
// package). A class is an engine class only when its package is on the
// allow-list's enginePackages; every other package is the game's, so a package
// nobody reviewed is flagged, not passed. A member is looked up through the
// base classes and judged by the class that declares it. The scan then types
// each receiver from declarations in scope, member types, method return types,
// casts, `auto` initialisers and range-for, and follows the chain.
//
// Limits (a source scan, not a compiler): macros are not expanded and templates
// are not instantiated. The scan follows source-declared local members,
// comma-declared fields, using / typedef and namespace aliases, standard smart
// pointers, and selected standard containers, iterators, factories and range
// loops. Unsupported or conflicting types remain unresolved; the `suspect` rule
// catches names declared only on game classes. Hex arithmetic remains a
// pointer-context heuristic. Per-site exceptions go in the allow-list with a
// reason.
//
// --mode: enforce fails on any finding; report prints and passes; auto (default)
// enforces when the plugin's sources set PLUGIN_MAP_MIGRATED, else reports.
// Output lines use the MSBuild/Visual Studio error format. Exit: 0 pass,
// 3 findings under enforce, 2 usage or unreadable input.

import { readFileSync, readdirSync, statSync, writeFileSync, existsSync } from 'node:fs';
import { join, relative, resolve, sep, dirname, basename } from 'node:path';
import { fileURLToPath } from 'node:url';

export const EXIT_OK = 0;
export const EXIT_USAGE = 2;
export const EXIT_VIOLATION = 3;

const SOURCE_EXT = /\.(cpp|cc|cxx|c|h|hpp|hxx|inl)$/i;
const SKIP_DIRS = new Set(['.git', 'build', 'obj', 'x64', 'node_modules', 'StarRupture SDK', 'game-sdk', 'plugin-sdk', 'StarRupture-ImGui', 'Tests', 'tests', 'out', 'bin', '.vs']);

const NOT_NAMES = new Set(['return', 'new', 'delete', 'if', 'else', 'for', 'while', 'switch', 'case', 'const', 'static', 'constexpr', 'auto', 'sizeof', 'alignof', 'offsetof', 'typedef', 'using', 'operator', 'throw', 'do', 'goto', 'break', 'continue', 'template', 'typename', 'class', 'struct', 'enum', 'union', 'namespace', 'public', 'private', 'protected', 'virtual', 'override', 'final', 'noexcept', 'this', 'true', 'false', 'nullptr', 'default', 'volatile', 'inline', 'mutable', 'extern', 'friend', 'explicit', 'else', 'and', 'or', 'not', 'co_return', 'co_await', 'decltype']);
const QUAL = new Set(['const', 'static', 'constexpr', 'volatile', 'inline', 'mutable', 'struct', 'class', 'enum', 'typename', 'extern', 'thread_local', 'register']);
// Pointer-like wrappers that name the type they hold.
const SMART_POINTERS = new Set(['shared_ptr', 'unique_ptr']);
const VALUE_WRAPPERS = new Set(['optional']);
const UNWRAP = new Set(['TObjectPtr', 'TWeakObjectPtr', 'TSharedPtr', 'TUniquePtr', 'TSharedRef', 'TLazyObjectPtr', 'TStrongObjectPtr', 'TNonNullPtr', ...SMART_POINTERS]);
const SEQUENCE_CONTAINERS = new Set(['TArray', 'TSet', 'TSparseArray', 'vector', 'deque', 'list', 'array', 'span', 'forward_list']);
const MAP_CONTAINERS = new Set(['TMap', 'map', 'unordered_map', 'multimap', 'unordered_multimap']);
const CONTAINERS = new Set([...SEQUENCE_CONTAINERS, ...MAP_CONTAINERS, 'unordered_set', 'set', 'multiset', 'unordered_multiset']);
const ELEMENT_CONTAINERS = new Set(['TArray', 'TSet', 'TSparseArray', 'vector', 'deque', 'list', 'array', 'span', 'forward_list', 'unordered_set', 'set', 'multiset', 'unordered_multiset']);
const PAIR_TYPES = new Set(['pair']);
const BUILTIN_TYPES = new Set(['bool', 'char', 'char8_t', 'char16_t', 'char32_t', 'double', 'float', 'int', 'long', 'short', 'signed', 'unsigned', 'void', 'wchar_t', 'int8', 'int16', 'int32', 'int64', 'uint8', 'uint16', 'uint32', 'uint64', 'int8_t', 'int16_t', 'int32_t', 'int64_t', 'uint8_t', 'uint16_t', 'uint32_t', 'uint64_t', 'size_t', 'ptrdiff_t']);
const CASTS = new Set(['static_cast', 'reinterpret_cast', 'const_cast', 'dynamic_cast']);
// A method declarator is followed immediately by one of these suffixes. Check
// only that token; searching to a later semicolon misclassifies comma calls.
const DECLARATION_TAIL_START = new Set([
  '{', ';', ':', '->', 'const', 'volatile', '&', '&&', 'noexcept', 'throw', 'try', 'override', 'final', 'requires', '[',
]);
const EXPRESSION_PREFIX_TOKENS = new Set([
  '=', 'return', 'co_return', 'throw', 'case', '?', '+', '-', '/', '%', '||', '&&', '!', '~', 'co_await', 'delete', 'new',
]);
// `Name<T>(...)` that returns a T.
const GENERIC_RETURNS = new Set(['Cast', 'CastChecked', 'FindObject', 'FindObjectFast', 'FindObjectImpl', 'GetDefaultObjImpl', 'GetObjectOfClass', 'make_shared', 'make_unique', ...SMART_POINTERS]);
const ITERATOR_ALGORITHMS = new Set(['find', 'find_if', 'find_if_not', 'lower_bound', 'upper_bound', 'min_element', 'max_element']);
const ITERATOR_LAMBDA_ELEMENT_PARAMS = new Map([
  ['find_if', [0]], ['find_if_not', [0]], ['lower_bound', [0]], ['upper_bound', [0]],
  ['min_element', [0, 1]], ['max_element', [0, 1]],
]);
const WRAPPER_NAMES = new Set([...UNWRAP, ...VALUE_WRAPPERS, ...CONTAINERS, ...PAIR_TYPES, 'std_iterator', 'TSubclassOf', 'PluginField', 'auto']);
const POINTERISH = new Set(['reinterpret_cast', 'uintptr_t', 'intptr_t', 'GetModuleHandleA', 'GetModuleHandleW', 'GetModuleHandle', 'DWORD64', 'SIZE_T']);
const POINTER_TYPES = new Set(['uint8_t', 'uint8', 'char', 'byte', 'BYTE', 'void', 'uintptr_t', 'intptr_t']);
const POINTER_SIZED_INTEGERS = new Set(['uintptr_t', 'intptr_t', 'std::uintptr_t', 'std::intptr_t', 'size_t', 'std::size_t', 'ptrdiff_t', 'std::ptrdiff_t', 'UINT_PTR', 'INT_PTR', 'ULONG_PTR', 'LONG_PTR', 'DWORD_PTR', 'SIZE_T', 'SSIZE_T', 'UPTRINT', 'PTRINT']);
const INTEGER_BITS = new Map([
  ['bool', 1], ['char', 8], ['int8', 8], ['uint8', 8], ['int8_t', 8], ['uint8_t', 8], ['BYTE', 8],
  ['short', 16], ['int16', 16], ['uint16', 16], ['int16_t', 16], ['uint16_t', 16], ['WORD', 16],
  ['int', 32], ['signed', 32], ['unsigned', 32], ['long', 32], ['unsigned long', 32], ['signed long', 32], ['short int', 16], ['unsigned short', 16],
  ['int32', 32], ['uint32', 32], ['int32_t', 32], ['uint32_t', 32], ['DWORD', 32], ['LONG', 32], ['ULONG', 32],
  ['long long', 64], ['signed long long', 64], ['unsigned long long', 64], ['__int64', 64], ['unsigned __int64', 64],
  ['int64', 64], ['uint64', 64], ['int64_t', 64], ['uint64_t', 64], ['DWORD64', 64], ['LONG64', 64], ['ULONG64', 64],
]);

// ---- source text ---------------------------------------------------------

// Dev builds define PLUGIN_DEV_ROW_FALLBACK; Release and Strict builds never do. Lines the
// compiler leaves out of a Release build are blanked (newlines kept, so line numbers hold):
// the body of `#ifdef PLUGIN_DEV_ROW_FALLBACK` or `#if defined(PLUGIN_DEV_ROW_FALLBACK)` up to
// its `#else` or `#endif`, and the `#else` body of `#ifndef PLUGIN_DEV_ROW_FALLBACK`.
// Every other conditional is left as it is.
const DEV_ROW_MACRO = 'PLUGIN_DEV_ROW_FALLBACK';
export function blankDevRowFallback(src, file = '') {
  const lines = src.split('\n');
  const stack = []; // { dev: 'ifdef' | 'ifndef' | null, skipping, line }
  let skipDepth = 0;
  let inComment = false;
  const devRe = new RegExp(`^\\s*#\\s*(?:(ifdef|ifndef)\\s+${DEV_ROW_MACRO}|if\\s+defined\\s*(?:\\(\\s*${DEV_ROW_MACRO}\\s*\\)|\\s${DEV_ROW_MACRO}))\\s*(?://.*|/\\*.*)?$`);
  for (let i = 0; i < lines.length; i++) {
    const text = lines[i].replace(/\r$/, '');
    const m = inComment ? null : /^\s*#\s*(ifdef|ifndef|if|elif|else|endif)\b/.exec(text);
    let blank = skipDepth > 0;
    if (m) {
      const kind = m[1];
      if (kind === 'if' || kind === 'ifdef' || kind === 'ifndef') {
        const dm = devRe.exec(text);
        const dev = dm ? (dm[1] ?? 'ifdef') : null;
        const skipping = dev === 'ifdef';
        stack.push({ dev, skipping, line: i + 1 });
        if (skipping) { skipDepth++; blank = true; }
      } else if (kind === 'endif') {
        const f = stack.pop();
        if (f?.skipping) { skipDepth--; blank = true; }
        else if (skipDepth > 0) blank = true;
      } else if (stack.length) {
        const f = stack[stack.length - 1];
        if (f.dev) {
          const want = f.dev === 'ifndef';
          if (f.skipping !== want) { skipDepth += want ? 1 : -1; f.skipping = want; }
          blank = true;
        }
      }
    }
    // Follow /* */ comments line by line on the original text; // and string literals end the scan of a line.
    for (let j = 0; j < text.length; j++) {
      if (inComment) { if (text[j] === '*' && text[j + 1] === '/') { inComment = false; j++; } }
      else if (text[j] === '/' && text[j + 1] === '*') { inComment = true; j++; }
      else if (text[j] === '/' && text[j + 1] === '/') break;
      else if (text[j] === '"' || text[j] === "'") {
        const q = text[j];
        for (j++; j < text.length && text[j] !== q; j++) if (text[j] === '\\') j++;
      }
    }
    if (blank) lines[i] = lines[i].replace(/[^\r]/g, ' ');
  }
  const open = stack.find((f) => f.skipping);
  if (open) throw new Error(`${file}${file ? ':' : ''}${open.line}: the conditional on ${DEV_ROW_MACRO} opened here has no matching #endif, so the rest of the file would not be checked`);
  return lines.join('\n');
}

// Comments, string and char literals, and preprocessor lines become spaces
// (newlines kept, so lines and offsets still match).
export function stripNonCode(src) {
  let out = '';
  const n = src.length;
  let lineStart = true;
  for (let i = 0; i < n; ) {
    const c = src[i];
    const d = src[i + 1];
    if (c === '\n') { out += c; i++; lineStart = true; continue; }
    if (lineStart && (c === ' ' || c === '\t' || c === '\r')) { out += c; i++; continue; }
    if (lineStart && c === '#') {
      // Keep macro replacement text so checker rules can inspect declarations in it.
      let end = i;
      while (end < n) {
        const newline = src.indexOf('\n', end);
        if (newline < 0) { end = n; break; }
        const continued = src[newline - 1] === '\\' || (src[newline - 1] === '\r' && src[newline - 2] === '\\');
        end = newline + 1;
        if (!continued) break;
      }
      const directive = src.slice(i, end);
      const define = /^[ \t]*#[ \t]*define[ \t]+[A-Za-z_]\w*(?:\([^\r\n)]*\))?[ \t]*/.exec(directive);
      if (define) {
        const replacement = ' '.repeat(define[0].length) + directive.slice(define[0].length);
        out += stripNonCode(replacement);
      } else {
        out += directive.replace(/[^\n]/g, ' ');
      }
      i = end;
      lineStart = i === 0 || src[i - 1] === '\n';
      continue;
    }
    lineStart = false;
    if (c === '/' && d === '/') {
      while (i < n && src[i] !== '\n') { out += ' '; i++; }
    } else if (c === '/' && d === '*') {
      const end = src.indexOf('*/', i + 2);
      const stop = end < 0 ? n : end + 2;
      for (; i < stop; i++) out += src[i] === '\n' ? '\n' : ' ';
    } else if (c === 'R' && d === '"' && /[^A-Za-z0-9_]/.test(src[i - 1] ?? ' ')) {
      const open = src.indexOf('(', i + 2);
      const delim = open < 0 ? '' : src.slice(i + 2, open);
      const end = open < 0 ? -1 : src.indexOf(')' + delim + '"', open);
      const stop = end < 0 ? n : end + delim.length + 2;
      for (; i < stop; i++) out += src[i] === '\n' ? '\n' : ' ';
    } else if (c === '"' || (c === "'" && !/[0-9a-fA-F]/.test(src[i - 1] ?? ' '))) {
      out += ' '; i++;
      while (i < n && src[i] !== c && src[i] !== '\n') {
        if (src[i] === '\\') { out += ' '; i++; }
        out += ' '; i++;
      }
      if (i < n && src[i] === c) { out += ' '; i++; }
    } else {
      out += c; i++;
    }
  }
  return out;
}

const TOKEN = /0[xX][0-9a-fA-F']+[uUlL]*|\d[\w.']*|[A-Za-z_]\w*|->|::|\.\.\.|\+\+|--|[^\s]/g;

export function tokenize(code) {
  const text = [];
  const line = [];
  let ln = 1;
  let last = 0;
  TOKEN.lastIndex = 0;
  let m;
  while ((m = TOKEN.exec(code))) {
    for (let k = last; k < m.index; k++) if (code.charCodeAt(k) === 10) ln++;
    last = m.index;
    text.push(m[0]);
    line.push(ln);
  }
  return { text, line };
}

const isIdent = (t) => t !== undefined && /^[A-Za-z_]/.test(t);
const isName = (t) => isIdent(t) && !NOT_NAMES.has(t);

function qualifiedOwnerBefore(T, methodIndex, start, operationStats = null) {
  // Walk only the owner's qualifier chain, stopping at the current statement;
  // a template-id is balanced as one qualifier component.
  if (T[methodIndex - 1] !== '::') return null;
  const ownerPartsReversed = [];
  let k = methodIndex - 2;
  while (k >= start) {
    if (operationStats) operationStats.qualifiedNameVisits = (operationStats.qualifiedNameVisits ?? 0) + 1;
    if (T[k] === '>') {
      let depth = 1;
      k--;
      while (k >= start && depth) {
        if (operationStats)
          operationStats.qualifiedNameVisits = (operationStats.qualifiedNameVisits ?? 0) + 1;
        if (T[k] === '>') depth++;
        else if (T[k] === '<') depth--;
        k--;
      }
      if (k >= start && isName(T[k])) { ownerPartsReversed.push(T[k]); k--; }
      else break;
    } else if (isName(T[k])) {
      ownerPartsReversed.push(T[k]);
      k--;
    } else break;
    if (T[k] === '::') k--;
    else break;
  }
  if (!ownerPartsReversed.length) return null;
  return { owner: ownerPartsReversed.reverse().join('::'), start: k + 1 };
}

const isDeclarationTailStart = (T, after) => DECLARATION_TAIL_START.has(T[after]);
const isNumber = (t) => t !== undefined && /^\d/.test(t);

// ---- the Game-SDK index --------------------------------------------------

const TYPE_HEAD = /^(class|struct)\s+(?:alignas\(\w+\)\s+)?(\w+)(?:\s+final)?(?:\s*:\s*([^;{]+?))?\s*$/;
// The names in a base list, in order: `public A, public IB, public MIPad::Pad<0x8, 0x360>` is A, IB, Pad.
const baseNames = (list) => {
  const names = [];
  let depth = 0, cur = '';
  for (const ch of `${list},`) {
    if (ch === '<') depth++;
    else if (ch === '>') depth--;
    if (ch === ',' && depth === 0) {
      const m = /([\w:]+)\s*(?:<.*>)?\s*$/.exec(cur);
      if (m) names.push(m[1].replace(/^.*::/, ''));
      cur = '';
    } else cur += ch;
  }
  return names;
};
const MEMBER_LINE = /^\t(\S.*?)\s+(\w+)(?:\[[^\]]*\])?\s*(?::\s*\d+)?;\s*\/\/\s*0x[0-9A-Fa-f]+\(0x/;
const MEMBER_NAME = /^\t\S.*?\s+(\w+)(?:\[[^\]]*\])?\s*(?::\s*\d+)?;\s*\/\/\s*0x[0-9A-Fa-f]+\(0x/gm;
const METHOD_LINE = /^\t(?:static\s+|virtual\s+)*(\S.*?)\s+(\w+)\s*\(.*\)\s*(?:const\s*)?(?:;|override;|$)/;

// Reads every *_classes.hpp and *_structs.hpp of a Dumper-7 SDK. `extraNames` on
// the result are identifiers that belong to no indexed game class: the function
// parameter structs' members and everything in Basic.hpp and UnrealContainers.hpp.
export function loadSdkIndex(sdkDir) {
  const types = new Map();
  const extraNames = new Set();
  const addIdentifiers = (file) => {
    if (existsSync(file)) for (const m of readFileSync(file, 'utf8').matchAll(/[A-Za-z_]\w*/g)) extraNames.add(m[0]);
  };
  addIdentifiers(join(sdkDir, 'Basic.hpp'));
  addIdentifiers(join(sdkDir, '..', 'UnrealContainers.hpp'));
  for (const f of readdirSync(sdkDir).filter((f) => /_parameters\.hpp$/.test(f))) {
    for (const m of readFileSync(join(sdkDir, f), 'utf8').matchAll(MEMBER_NAME)) extraNames.add(m[1]);
  }
  // The game's parameters structs (`Params::Class_Function`), told apart from a plugin's own
  // struct by name: only these names, written with the Params:: qualifier, count.
  const paramsStructs = new Set();
  for (const f of readdirSync(sdkDir).filter((f) => /_parameters\.hpp$/.test(f)))
    for (const m of readFileSync(join(sdkDir, f), 'utf8').matchAll(/^struct\s+(\w+)(?:\s+final)?\s*$/gm)) paramsStructs.add(m[1]);
  const files = readdirSync(sdkDir).filter((f) => /_(classes|structs)\.hpp$/.test(f));
  for (const f of files) {
    const pkg = f.replace(/_(classes|structs)\.hpp$/, '');
    const lines = readFileSync(join(sdkDir, f), 'utf8').split('\n');
    let cur = null;
    for (const raw of lines) {
      const ln = raw.replace(/\r$/, '');
      if (!cur) {
        const h = TYPE_HEAD.exec(ln);
        if (h) cur = { name: h[2], kind: h[1], bases: h[3] ? baseNames(h[3]) : [], pkg, members: new Map(), methods: new Map() };
        continue;
      }
      if (ln.startsWith('};')) {
        if (!types.has(cur.name)) types.set(cur.name, cur); // first definition wins (NameCollisions)
        cur = null;
        continue;
      }
      let m = MEMBER_LINE.exec(ln);
      if (m) { cur.members.set(m[2], m[1].trim()); continue; }
      m = METHOD_LINE.exec(ln);
      if (m && !/^(return|if|for|while)\b/.test(m[1])) cur.methods.set(m[2], m[1].trim());
    }
  }
  types.extraNames = extraNames;
  types.paramsStructs = paramsStructs;
  return types;
}

// ---- allow-list ----------------------------------------------------------

export function loadAllow(file) {
  const a = JSON.parse(readFileSync(file, 'utf8'));
  const problems = [];
  const engine = new Set();
  for (const g of a.enginePackages ?? []) {
    if (!g.reason || !String(g.reason).trim()) problems.push(`enginePackages entry ${JSON.stringify(g.names)} has no reason`);
    for (const n of g.names ?? []) engine.add(n);
  }
  const gamePackages = (a.gamePackages ?? []).map((g) => {
    if (!g.reason || !String(g.reason).trim()) problems.push(`gamePackages entry ${g.pattern} has no reason`);
    return new RegExp(g.pattern);
  });
  const exceptions = a.exceptions ?? [];
  for (const e of exceptions) if (!e.reason || !String(e.reason).trim()) problems.push(`exception ${JSON.stringify(e)} has no reason`);
  if (problems.length) throw new Error(`${file}: ${problems.join('; ')}`);
  return { enginePackages: engine, gamePackages, exceptions };
}

// ---- type text -----------------------------------------------------------

// Parses a type at tokens[i]. Returns { type: { n, a, ind }, next } or null.
// n: the last name of a qualified name; a: template arguments; ind: any * or &.
function parseType(T, i, depth = 0) {
  let p = i;
  while (QUAL.has(T[p])) p++;
  if (!isIdent(T[p]) || (NOT_NAMES.has(T[p]) && T[p] !== 'auto')) return null;
  const names = [T[p++]];
  while (T[p] === '::' && isIdent(T[p + 1])) { names.push(T[p + 1]); p += 2; }
  let n = names[names.length - 1];
  let a = [];
  if (T[p] === '<' && (CONTAINERS.has(n) || UNWRAP.has(n) || VALUE_WRAPPERS.has(n) || PAIR_TYPES.has(n) || n === 'TSubclassOf' || n === 'PluginField') && depth < 6) {
    if (n === 'array' || n === 'span') {
      const element = parseType(T, p + 1, depth + 1);
      if (!element) return null;
      a = [element.type];
      p = element.next;
      if (T[p] === ',') {
        p++;
        while (p < T.length && T[p] !== '>') p++;
      }
      if (T[p] !== '>') return null;
      p++;
    } else {
      const r = parseTypeArgs(T, p, depth);
      if (!r) return null;
      a = r.args;
      p = r.next;
    }
  }
  if (T[p] === '::' && ['iterator', 'const_iterator', 'reverse_iterator', 'const_reverse_iterator'].includes(T[p + 1])) {
    if (MAP_CONTAINERS.has(n) && a.length >= 2) a = [{ n: 'pair', a: [a[0], a[1]], ind: false }];
    else if (ELEMENT_CONTAINERS.has(n) && a.length) a = [a[0]];
    else return null;
    n = 'std_iterator';
    p += 2;
  }
  let ind = false;
  while (T[p] === '*' || T[p] === '&' || T[p] === 'const' || T[p] === '&&') { if (T[p] !== 'const') ind = true; p++; }
  return { type: { n, a, ind, ...(names.length > 1 ? { qualifiedName: names.join('::') } : {}) }, next: p };
}

// tokens[p] is `<`; returns the parsed arguments and the index after `>`.
function parseTypeArgs(T, p, depth) {
  const args = [];
  p++;
  for (;;) {
    const r = parseType(T, p, depth + 1);
    if (!r) return null;
    args.push(r.type);
    p = r.next;
    if (T[p] === ',') { p++; continue; }
    if (T[p] === '>') return { args, next: p + 1 };
    return null;
  }
}

// Strips pointer-like wrappers: TObjectPtr<X> is X.
function unwrap(t) {
  while (t && UNWRAP.has(t.n) && t.a.length) t = { ...t.a[0], ind: true };
  if (t && t.n === 'TSubclassOf') return { n: 'UClass', a: [], ind: true };
  return t ?? null;
}

function valueType(t) {
  if (!t) return null;
  if (SMART_POINTERS.has(t.n) && t.a.length) return { ...t.a[0], ind: true, smart: true };
  return unwrap(t);
}

const textTypeCache = new Map();
function typeFromText(text) {
  if (textTypeCache.has(text)) return textTypeCache.get(text);
  const code = text.replace(/\b(class|struct|enum)\b/g, ' ');
  const { text: T } = tokenize(code);
  const r = parseType(T, 0);
  const t = r ? valueType(r.type) : null;
  textTypeCache.set(text, t);
  return t;
}

// ---- the scan ------------------------------------------------------------

class Context {
  constructor({ index, allow, plugin }) {
    this.index = index;
    this.allow = allow;
    this.plugin = plugin;
    this.memberCache = new Map();
    this.sizeChecked = new Set();
    this.liveSized = new Map(); // struct -> names of its SR_SIZE specs
    this.localTypes = new Map(); // explicitly declared plugin types and their known members
    this.localTypesQualified = new Map(); // qualified source-declared types where their scope is known
    this.globals = new Map(); // name -> type | null (ambiguous)
    this.funcs = new Map();
    this.aliases = new Map(); // file-scope aliases; conflicting declarations become unknown
    this.suspectNames = this.buildSuspects();
  }

  isEnginePkg(pkg) { return this.allow.enginePackages.has(pkg); }
  isGame(name) { const t = this.index.get(name); return !!t && !this.isEnginePkg(t.pkg); }
  isGameStruct(name) { const t = this.index.get(name); return !!t && t.kind === 'struct' && !this.isEnginePkg(t.pkg); }
  known(t) { return !!t && (this.index.has(t.n) || WRAPPER_NAMES.has(t.n) || this.localTypes.has(t.n) || (t.qualifiedName && this.localTypesQualified.has(t.qualifiedName))); }

  localHasMember(name) {
    for (const t of this.localTypesQualified.values()) if (t.members.has(name)) return true;
    for (const t of this.localTypes.values()) if (t.members.has(name)) return true;
    return false;
  }
  localType(key) { return key?.includes('::') ? this.localTypesQualified.get(key) ?? null : this.localTypes.get(key) ?? null; }

  // `cls` and every class it derives from, the first base line first, each once.
  ancestry(cls) {
    const out = [];
    const seen = new Set();
    const stack = [cls];
    while (stack.length && out.length < 256) {
      const c = this.index.get(stack.pop());
      if (!c || seen.has(c.name)) continue;
      seen.add(c.name);
      out.push(c);
      for (let i = c.bases.length - 1; i >= 0; i--) stack.push(c.bases[i]);
    }
    return out;
  }

  // The class that declares `member`, walking the bases.
  findMember(cls, member) {
    const key = cls + '\0' + member;
    if (this.memberCache.has(key)) return this.memberCache.get(key);
    let found = null;
    for (const c of this.ancestry(cls)) {
      if (c.members.has(member)) { found = { owner: c.name, text: c.members.get(member), game: !this.isEnginePkg(c.pkg) }; break; }
    }
    this.memberCache.set(key, found);
    return found;
  }

  methodReturn(cls, name) {
    for (const c of this.ancestry(cls)) {
      if (c.methods.has(name)) return typeFromText(c.methods.get(name));
    }
    return null;
  }

  // Member names declared only on the game's own classes (packages matching
  // gamePackages): in no other package, never as a method, not in the core headers.
  buildSuspects() {
    const game = new Set();
    const other = new Set(this.index.extraNames);
    for (const t of this.index.values()) {
      const own = this.allow.gamePackages.some((re) => re.test(t.pkg));
      for (const m of t.members.keys()) (own ? game : other).add(m);
      for (const m of t.methods.keys()) other.add(m);
    }
    const out = new Set();
    for (const m of game) if (!other.has(m) && m.length >= 4 && !/^(Pad|BitPad|Unk)_/.test(m)) out.add(m);
    return out;
  }
}

function matchClose(T) {
  const m = new Int32Array(T.length).fill(-1);
  const st = [];
  for (let i = 0; i < T.length; i++) {
    const t = T[i];
    if (t === '(' || t === '[' || t === '{') st.push(i);
    else if (t === ')' || t === ']' || t === '}') {
      if (st.length) { const o = st.pop(); m[o] = i; m[i] = o; }
    }
  }
  return m;
}

// The template parameter names of each `template <...>` and the tokens of the declaration they govern.
function templateParameterRanges(T, close) {
  const ranges = [];
  for (let i = 0; i < T.length; i++) {
    if (T[i] !== 'template' || T[i + 1] !== '<') continue;
    const names = new Set();
    let depth = 0;
    let p = i + 1;
    for (; p < T.length; p++) {
      if (T[p] === '<') depth++;
      else if (T[p] === '>' && --depth === 0) break;
      else if ((T[p] === '(' || T[p] === '[' || T[p] === '{') && close[p] >= 0) p = close[p];
      else if (depth === 1 && (T[p] === 'typename' || T[p] === 'class')) {
        let n = p + 1;
        if (T[n] === '...') n++;
        if (isName(T[n]) && [',', '=', '>'].includes(T[n + 1])) names.add(T[n]);
      }
    }
    let end = p + 1;
    while (end < T.length && T[end] !== ';' && T[end] !== '{') end = (T[end] === '(' || T[end] === '[') && close[end] >= 0 ? close[end] + 1 : end + 1;
    if (T[end] === '{' && close[end] >= 0) end = close[end];
    if (names.size) ranges.push({ start: i, end, names });
  }
  return ranges;
}

function prepareFile(code, operationStats = null) {
  const { text: T, line: L } = tokenize(code);
  const close = matchClose(T);
  const count = T.length;
  const stmtStart = new Int32Array(count);
  const stmtEnd = new Int32Array(count);
  const stmtInfo = new Map();
  const uses = new Map();
  const declNames = new Set();
  const methodOwnerAt = new Array(count).fill(null);
  const qualifiedMethodAt = new Array(count).fill(null);
  const parenDepth = new Int32Array(count);
  const braceDepth = new Int32Array(count);
  const bracketDepth = new Int32Array(count);
  const expressionPrefix = new Uint8Array(count);
  const decltypeDelta = new Int32Array(count + 1);
  let segment = 0;
  let parens = 0, braces = 0, brackets = 0;
  let hasExpressionPrefix = false;
  for (let i = 0; i < count; i++) {
    parenDepth[i] = parens;
    braceDepth[i] = braces;
    bracketDepth[i] = brackets;
    expressionPrefix[i] = hasExpressionPrefix ? 1 : 0;
    stmtStart[i] = segment;
    let info = stmtInfo.get(segment);
    if (!info) { info = { hasConst: false, pointerish: false, resolvedSize: new Set() }; stmtInfo.set(segment, info); }
    if (T[i] === 'const' || T[i] === 'constexpr') info.hasConst = true;
    if (POINTERISH.has(T[i]) || (POINTER_TYPES.has(T[i]) && T[i + 1] === '*') ||
        (T[i] === '*' && T[i + 1] === '(' &&
          (i === segment || (!isName(T[i - 1]) && T[i - 1] !== ')' && T[i - 1] !== ']')))) info.pointerish = true;
    if (T[i] === 'resolvedSize' && T[i - 1] === '.' && isIdent(T[i - 2])) info.resolvedSize.add(T[i - 2]);
    if (isIdent(T[i])) {
      let positions = uses.get(T[i]);
      if (!positions) { positions = []; uses.set(T[i], positions); }
      positions.push(i);
    }
    if (T[i] === 'decltype' && T[i + 1] === '(' && close[i + 1] >= 0) {
      const start = i + 2;
      const end = close[i + 1];
      if (start < end) { decltypeDelta[start]++; decltypeDelta[end]--; }
    }
    if (CONTAINERS.has(T[i]) && T[i + 1] === '<' && T[i - 1] !== '.' && T[i - 1] !== '->') {
      const parsed = parseType(T, i);
      if (parsed && CONTAINERS.has(parsed.type.n)) declNames.add(parsed.next);
    }
    if ([';', '{', '}'].includes(T[i])) {
      for (let k = segment; k < i; k++) stmtEnd[k] = i;
      stmtEnd[i] = i;
      segment = i + 1;
      hasExpressionPrefix = false;
    }
    if (EXPRESSION_PREFIX_TOKENS.has(T[i]))
      hasExpressionPrefix = true;
    if (T[i] === '(') parens++;
    else if (T[i] === ')') parens--;
    else if (T[i] === '{') braces++;
    else if (T[i] === '}') braces--;
    else if (T[i] === '[') brackets++;
    else if (T[i] === ']') brackets--;
  }
  for (let k = segment; k < count; k++) { stmtStart[k] = segment; stmtEnd[k] = count; }
  // This bounded prepass recognizes qualified method declarators once. Its
  // header index is also used by scanFile, so both passes agree on which
  // qualified names are declarations. Accepted owner ranges are applied in a
  // single token sweep; each token is assigned at most once (O(tokens + ranges)).
  const ownerStarts = new Map();
  for (let i = 0; i < count; i++) {
    if (operationStats) operationStats.ownerCandidateVisits = (operationStats.ownerCandidateVisits ?? 0) + 1;
    if (!isName(T[i]) || T[i + 1] !== '(' || close[i + 1] < 0 || T[i - 1] !== '::') continue;
    const ownerInfo = qualifiedOwnerBefore(T, i, stmtStart[i], operationStats);
    if (!ownerInfo) continue;
    const open = i + 1;
    const start = stmtStart[ownerInfo.start];
    const sameLevel = parenDepth[open] === parenDepth[start] &&
      braceDepth[open] === braceDepth[start] && bracketDepth[open] === bracketDepth[start];
    const after = close[open] + 1;
    const end = stmtEnd[open];
    if (operationStats) operationStats.declarationTailChecks = (operationStats.declarationTailChecks ?? 0) + 1;
    const declarationTail = isDeclarationTailStart(T, after);
    const constructorHeader = ownerInfo.owner.split('::').at(-1) === T[i] &&
      (T[after] === '{' || T[after] === ':' || T[after] === 'try');
    if (!sameLevel || expressionPrefix[i] || T[ownerInfo.start - 1] === ',' || !declarationTail ||
        (ownerInfo.start === start && !constructorHeader)) continue;
    const owner = ownerInfo.owner;
    qualifiedMethodAt[i] = { owner, open, end };
    if (!ownerStarts.has(start)) ownerStarts.set(start, []);
    ownerStarts.get(start).push({ owner, end });
    if (operationStats) operationStats.qualifiedMethodHeaders = (operationStats.qualifiedMethodHeaders ?? 0) + 1;
  }
  // The range-end stack is nested by source order, so popping expired entries
  // and applying each opening event once avoids overlapping statement writes.
  const activeOwners = [];
  for (let i = 0; i < count; i++) {
    while (activeOwners.length && activeOwners.at(-1).end < i) activeOwners.pop();
    for (const candidate of ownerStarts.get(i) ?? []) activeOwners.push(candidate);
    if (operationStats) operationStats.ownerSweepVisits = (operationStats.ownerSweepVisits ?? 0) + 1;
    if (activeOwners.length) {
      methodOwnerAt[i] = activeOwners.at(-1).owner;
      if (operationStats) operationStats.ownerAssignments = (operationStats.ownerAssignments ?? 0) + 1;
    }
  }
  const decltypeInside = new Uint8Array(count);
  let nestedDecltype = 0;
  for (let i = 0; i < count; i++) {
    nestedDecltype += decltypeDelta[i];
    decltypeInside[i] = nestedDecltype > 0 ? 1 : 0;
  }
  const castStarts = new Map();
  for (let i = 0; i < count; i++) {
    if ((!CASTS.has(T[i]) && T[i] !== 'bit_cast') || T[i + 1] !== '<') continue;
    let targetEnd = i + 2;
    let angleDepth = 0;
    for (; targetEnd < count; targetEnd++) {
      if (T[targetEnd] === '<') angleDepth++;
      else if (T[targetEnd] === '>') {
        if (angleDepth === 0) break;
        angleDepth--;
      }
    }
    if (T[targetEnd] !== '>' || T[targetEnd + 1] !== '(') continue;
    const parsed = parseType(T, i + 2);
    const targetText = T.slice(i + 2, targetEnd).join(' ');
    const targetType = parsed?.next === targetEnd ? parsed.type : {
      n: targetText, a: [], ind: T.slice(i + 2, targetEnd).includes('*'),
    };
    const open = targetEnd + 1;
    const end = close[open];
    if (end <= open + 1) continue;
    if (!castStarts.has(open + 1)) castStarts.set(open + 1, []);
    castStarts.get(open + 1).push({ argStart: open + 1, end: end - 1, type: targetType, text: targetText, kind: T[i] });
  }
  const castAt = new Array(count).fill(null);
  const activeCasts = [];
  for (let i = 0; i < count; i++) {
    while (activeCasts.length && activeCasts[activeCasts.length - 1].end < i) activeCasts.pop();
    for (const cast of castStarts.get(i) ?? []) activeCasts.push(cast);
    castAt[i] = activeCasts[activeCasts.length - 1] ?? null;
  }
  return { text: T, line: L, close, stmtStart, stmtEnd, stmtInfo, uses, declNames, methodOwnerAt, qualifiedMethodAt,
    decltypeInside, castAt, templateRanges: templateParameterRanges(T, close) };
}

function prepareLiveElementIndex(T, close, liveSized) {
  const liveNames = new Set([...liveSized.values()].flatMap((names) => [...names]));
  const rootAt = new Int32Array(T.length).fill(-1);
  const calls = [];
  const active = [];
  for (let i = 0; i < T.length; i++) {
    while (active.length && active[active.length - 1].end < i) active.pop();
    if (T[i] === 'ElementAt' && T[i + 1] === '(' && close[i + 1] >= 0) {
      const parent = active.at(-1);
      const root = parent ? parent.root : calls.length;
      if (!parent) calls.push({ end: close[i + 1], specs: new Set() });
      active.push({ end: close[i + 1], root });
    }
    const current = active.at(-1);
    if (!current) continue;
    rootAt[i] = current.root;
    if (liveNames.has(T[i])) calls[current.root].specs.add(T[i]);
  }
  return { rootAt, calls };
}

const sameType = (a, b) => JSON.stringify(a) === JSON.stringify(b);

// Names a declaration-only file added to a map. A plugin source entry replaces them and is never replaced by them.
const declNamesOf = new WeakMap();

function addGlobal(map, name, type, fromDecls = false) {
  const owned = declNamesOf.get(map) ?? declNamesOf.set(map, new Set()).get(map);
  if (fromDecls) {
    if (map.has(name)) return;
    owned.add(name);
  } else if (owned.delete(name)) map.delete(name);
  if (!map.has(name)) map.set(name, type);
  else if (map.get(name) !== null && !sameType(map.get(name), type)) map.set(name, null);
}

// Scans one file. `collect` is the first pass: it fills ctx.globals and ctx.funcs
// and reports nothing.
function scanFile(ctx, file, code, collect, registerTypes = collect) {
  const declOnly = !!code.declOnly;
  const { text: T, line: L, close, stmtStart, stmtEnd, stmtInfo, uses, declNames, methodOwnerAt, qualifiedMethodAt, decltypeInside, castAt } = code.tokens;
  const findings = [];
  const seen = new Set();
  const forwardTypeRefs = new Set();
  const report = (kind, idx, what, extra = {}) => {
    if (collect) return;
    if ((kind === 'member' || kind === 'suspect') && decltypeInside[idx]) return;
    const key = kind + ':' + idx;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({ file, line: L[idx], kind, what, ...extra });
  };

  const scopes = [{ kind: 'file', syms: new Map(), aliases: new Map(), namespaceAliases: new Map(), typeName: null,
    namespaceKey: '', classKey: null, thisType: null, methodOwner: null, pendingMethodOwner: null }];
  const parens = [];
  const lambdaParameterTypes = new Map();
  let lastParen = null;
  let unresolved = 0;

  const isTemplateParam = (name, idx) => {
    return code.tokens.templateRanges.some((r) => idx > r.start && idx < r.end && r.names.has(name));
  };

  const qualifiedLocalName = (name) => [
    ...(scopes.at(-1).classKey ?? scopes.at(-1).namespaceKey ?? '').split('::').filter(Boolean),
    name,
  ].filter(Boolean).join('::');

  const lookup = (name) => {
    for (let k = parens.length - 1; k >= 0; k--) if (parens[k].has(name)) return parens[k].get(name);
    if (lastParen && lastParen.has(name)) return lastParen.get(name);
    for (let k = scopes.length - 1; k >= 0; k--) {
      if (scopes[k].syms.has(name)) return scopes[k].syms.get(name);
      const owner = scopes[k].thisType && ctx.localType(scopes[k].thisType);
      const inherited = localMember(owner, name);
      if (inherited) return inherited;
    }
    if (ctx.globals.has(name)) return ctx.globals.get(name);
    return null;
  };

  function localMember(local, name) {
    for (let depth = 0; local && depth < 64; depth++) {
      if (local.members.has(name)) return local.members.get(name);
      const base = ctx.localType(local.base);
      if (base === local) return null;
      local = base;
    }
    return null;
  }

  function resolveType(t, seen = new Set(), owner = null) {
    if (!t) return null;
    if (t.localKey && ctx.localType(t.localKey)) return { ...t, localKey: t.localKey };
    if (t.qualifiedName) {
      const expanded = expandNamespaceAliases(t.qualifiedName);
      if (expanded === null) return null;
      if (expanded !== t.qualifiedName) t = { ...t, qualifiedName: expanded };
    }
    if (t.qualifiedName && !ctx.index.has(t.n) && !WRAPPER_NAMES.has(t.n) && !BUILTIN_TYPES.has(t.n)) {
      const local = ctx.localTypesQualified.get(t.qualifiedName);
      if (local) return { ...t, localKey: t.qualifiedName };
      const parts = t.qualifiedName.split('::');
      for (let split = parts.length - 1; split > 0; split--) {
        const aliasName = parts.slice(0, split).at(-1);
        let alias;
        for (let k = scopes.length - 1; k >= 0; k--) {
          if (scopes[k].aliases.has(aliasName)) { alias = scopes[k].aliases.get(aliasName); break; }
        }
        alias ??= ctx.aliases.get(aliasName);
        if (!alias || seen.has(aliasName)) continue;
        const { aliasOwner, ...aliasType } = alias;
        const base = resolveType(aliasType, new Set(seen).add(aliasName), aliasOwner ?? owner);
        const baseKey = base?.localKey ?? base?.qualifiedName ?? base?.n;
        const nestedKey = baseKey ? `${baseKey}::${parts.slice(split).join('::')}` : null;
        if (nestedKey && ctx.localTypesQualified.has(nestedKey)) return { ...t, localKey: nestedKey };
      }
      if (t.qualifiedName.startsWith('std::')) return { ...t, external: true };
      if (collect) forwardTypeRefs.add(t.qualifiedName);
      return null;
    }
    let alias = null;
    let found = false;
    for (let k = scopes.length - 1; k >= 0; k--) {
      if (scopes[k].aliases.has(t.n)) { alias = scopes[k].aliases.get(t.n); found = true; break; }
    }
    if (!found && ctx.aliases.has(t.n)) { alias = ctx.aliases.get(t.n); found = true; }
    if (found) {
      if (!alias || seen.has(t.n)) return null;
      if (alias.qualifiedName?.split('::').at(-1) === alias.n && ctx.index.has(alias.n)) {
        const { aliasOwner, ...aliasType } = alias;
        return { ...aliasType, ind: alias.ind || t.ind };
      }
      const nextSeen = new Set(seen);
      nextSeen.add(t.n);
      const { aliasOwner, ...aliasType } = alias;
      return resolveType({ ...aliasType, ind: alias.ind || t.ind }, nextSeen, aliasOwner ?? owner);
    }
    const args = t.a.map((arg) => resolveType(arg, seen, owner));
    if (args.some((arg) => !arg)) return null;
    if (owner) {
      const ownerName = `${owner}::${t.n}`;
      if (ctx.localTypesQualified.has(ownerName)) return { ...t, a: args, localKey: ownerName };
    }
    for (let k = scopes.length - 1; k >= 0; k--) {
      if (scopes[k].classKey) {
        const className = `${scopes[k].classKey}::${t.n}`;
        if (ctx.localTypesQualified.has(className)) return { ...t, a: args, localKey: className };
      }
      if (scopes[k].namespaceKey) {
        const namespaceName = `${scopes[k].namespaceKey}::${t.n}`;
        if (ctx.localTypesQualified.has(namespaceName)) return { ...t, a: args, localKey: namespaceName };
      }
    }
    const local = ctx.localTypes.get(t.n);
    if (!local && !ctx.index.has(t.n) && !WRAPPER_NAMES.has(t.n) && !BUILTIN_TYPES.has(t.n) && collect) forwardTypeRefs.add(t.n);
    return { ...t, a: args, ...(local ? { localKey: t.n } : {}) };
  }

  function enclosingMethodOwner(i) {
    const scope = scopes.at(-1);
    if (scope?.methodOwner) return scope.methodOwner;
    const raw = methodOwnerAt[i];
    if (!raw) return null;
    const namespaceKey = scope?.namespaceKey ?? '';
    return namespaceKey && raw !== namespaceKey && !raw.startsWith(`${namespaceKey}::`)
      ? `${namespaceKey}::${raw}` : raw;
  }

  const elemOf = (t) => {
    if (!t) return null;
    if (MAP_CONTAINERS.has(t.n) && t.a.length >= 2) return { n: 'pair', a: [t.a[0], t.a[1]], ind: false };
    if (ELEMENT_CONTAINERS.has(t.n) && t.a[0]) return unwrap(t.a[0]);
    return null;
  };

  function bindIteratorAlgorithmLambda(open, end, element) {
    const elementParams = ITERATOR_LAMBDA_ELEMENT_PARAMS.get(T[open - 1]);
    if (!elementParams) return;
    let comma = -1;
    for (let p = open + 1; p < end; p++) {
      if (['(', '[', '{'].includes(T[p]) && close[p] > p) { p = close[p]; continue; }
      if (T[p] === ',') { comma = p; break; }
    }
    if (comma < 0) return;
    for (let p = comma + 1; p < end; p++) {
      if (T[p] !== '[' || close[p] < 0) continue;
      const paramsOpen = close[p] + 1;
      if (T[paramsOpen] !== '(' || close[paramsOpen] < 0) continue;
      let parameterIndex = 0;
      for (let k = paramsOpen + 1; k < close[paramsOpen]; k++) {
        if (['(', '[', '{'].includes(T[k]) && close[k] > k) { k = close[k]; continue; }
        if (T[k] === ',') { parameterIndex++; continue; }
        if (T[k] !== 'auto') continue;
        let name = k + 1;
        while (['*', '&', '&&', 'const'].includes(T[name])) name++;
        if (elementParams.includes(parameterIndex) && isName(T[name])) lambdaParameterTypes.set(k, element);
      }
      return;
    }
  }

  function storeAlias(name, type) {
    const scope = scopes[scopes.length - 1];
    const aliasOwner = scope.classKey ?? scope.namespaceKey ?? null;
    const target = type ? { ...type, aliasOwner } : null;
    if (collect && target) resolveType(target, new Set(), aliasOwner);
    if (scope.aliases.has(name) && !sameType(scope.aliases.get(name), target)) scope.aliases.set(name, null);
    else scope.aliases.set(name, target);
    if (scope.kind === 'file' || scope.kind === 'namespace') addGlobal(ctx.aliases, name, target, declOnly);
  }

  function expandNamespaceAliases(name) {
    const parts = name.split('::');
    for (let k = scopes.length - 1; k >= 0; k--) {
      const aliases = scopes[k].namespaceAliases;
      if (!aliases?.has(parts[0])) continue;
      const target = aliases.get(parts[0]);
      return target ? `${target}${parts.length > 1 ? `::${parts.slice(1).join('::')}` : ''}` : null;
    }
    return name;
  }

  function parseNamespaceAlias(i) {
    if (!isName(T[i + 1]) || T[i + 2] !== '=') return false;
    const parts = [];
    for (let p = i + 3; p < T.length; p++) {
      if (isIdent(T[p])) { parts.push(T[p]); continue; }
      if (T[p] === '::' && parts.length) continue;
      if (T[p] === ';' && parts.length) {
        const scope = scopes[scopes.length - 1];
        const target = parts.join('::');
        if (scope.namespaceAliases.has(T[i + 1]) && scope.namespaceAliases.get(T[i + 1]) !== target) {
          scope.namespaceAliases.set(T[i + 1], null);
        } else scope.namespaceAliases.set(T[i + 1], target);
        return true;
      }
      return false;
    }
    return false;
  }

  function parseAlias(i) {
    if (T[i] === 'using' && isName(T[i + 1]) && T[i + 2] === '=') {
      const type = parseType(T, i + 3);
      if (type && T[type.next] === ';') { storeAlias(T[i + 1], type.type); return true; }
    }
    if (T[i] === 'typedef') {
      const type = parseType(T, i + 1);
      if (type && isName(T[type.next]) && T[type.next + 1] === ';') { storeAlias(T[type.next], type.type); return true; }
    }
    return false;
  }

  // Parses a primary and its postfix operators from T[i]. Returns { type, end }.
  function evalChain(i) {
    let { type, end } = evalPrimary(i);
    let p = end;
    for (;;) {
      const t = T[p];
      if ((t === '.' || t === '->') && isIdent(T[p + 1])) {
        const name = T[p + 1];
        let q = p + 2;
        if (T[q] === '<') { const r = parseTypeArgs(T, q, 0); if (r) q = r.next; }
        const call = T[q] === '(';
        type = member(type, name, call, p + 1);
        p = call && close[q] >= 0 ? close[q] + 1 : q;
      } else if (t === '[' && close[p] >= 0) {
        type = type ? (ELEMENT_CONTAINERS.has(type.n) ? elemOf(type) : type.ind ? type : null) : null;
        p = close[p] + 1;
      } else if (t === '(' && close[p] >= 0) {
        type = null;
        p = close[p] + 1;
      } else break;
    }
    return { type, end: p };
  }

  // The type of `recv.name` or `recv.name(...)`; reports a game member.
  function member(recv, name, call, idx) {
    if (!recv) {
      if (!call && ctx.suspectNames.has(name)) report('suspect', idx, `.${name}`, { member: name });
      else unresolved++;
      return null;
    }
    if (recv.smart) {
      const pointed = { ...recv, smart: false };
      if (call && (name === 'get' || name === 'operator->')) return pointed;
      return member(pointed, name, call, idx);
    }
    if (recv.external) return null;
    if (VALUE_WRAPPERS.has(recv.n)) {
      const value = recv.a[0] ?? null;
      if (call && ['value', 'operator*', 'operator->'].includes(name)) return value;
      return value ? member(value, name, call, idx) : null;
    }
    if (recv.n === 'std_iterator') {
      const element = recv.a[0];
      if (call && (name === 'operator*' || name === 'operator->')) return element;
      if (element?.n === 'pair' && (name === 'first' || name === 'second')) return element.a[name === 'first' ? 0 : 1] ?? null;
      return element ? member(element, name, call, idx) : null;
    }
    if (recv.n === 'pair' && (name === 'first' || name === 'second')) return recv.a[name === 'first' ? 0 : 1] ?? null;
    if (CONTAINERS.has(recv.n)) {
      if (name === 'Data' || name === 'GetData') return recv;
      const element = elemOf(recv);
      if (call && element && ['begin', 'cbegin', 'end', 'cend', 'rbegin', 'rend', 'crbegin', 'crend'].includes(name)) {
        return { n: 'std_iterator', a: [element], ind: true };
      }
      if (call && MAP_CONTAINERS.has(recv.n) && ['find', 'lower_bound', 'upper_bound'].includes(name)) {
        return { n: 'std_iterator', a: [element], ind: true };
      }
      if (call && MAP_CONTAINERS.has(recv.n) && ['at', 'operator[]'].includes(name)) return recv.a[1] ?? null;
      return null;
    }
    if (recv.n === 'PluginField') return call && name === 'In' ? unwrap(recv.a[0]) : null;
    if (!ctx.index.has(recv.n)) {
      const local = ctx.localType(recv.localKey ?? recv.n);
      if (local) {
        if (local.ambiguous) {
          if (!call && ctx.suspectNames.has(name)) report('suspect', idx, `.${name}`, { member: name });
          else unresolved++;
          return null;
        }
        if (call && local.methods.has(name)) return local.methods.get(name);
        if (!call) {
          const inherited = localMember(local, name);
          if (inherited) return inherited;
        }
        if (!call && ctx.suspectNames.has(name)) report('suspect', idx, `.${name}`, { member: name });
        else unresolved++;
        return null;
      }
      // A template parameter stands for whatever the caller passes. It stays a suspect unless a
      // plugin or declaration type also has a member of that name, which could be the argument.
      if (!call && ctx.suspectNames.has(name) && !(isTemplateParam(recv.n, idx) && ctx.localHasMember(name))) report('suspect', idx, `.${name}`, { member: name });
      else unresolved++;
      return null;
    }
    if (call) return ctx.localType(recv.localKey ?? recv.n)?.methods.get(name) ?? ctx.methodReturn(recv.n, name);
    const m = ctx.findMember(recv.n, name);
    if (!m) return null;
    if (m.game) report('member', idx, `${recv.n}::${name}`, { cls: recv.n, owner: m.owner, pkg: ctx.index.get(m.owner).pkg, member: name });
    return resolveType(typeFromText(m.text));
  }

  function evalPrimary(i) {
    const t = T[i];
    if (t === '*' || t === '&') return evalPrimary(i + 1);
    if (t === '(') {
      const c = close[i];
      if (c < 0) return { type: null, end: i + 1 };
      // C-style cast: (Known*)operand
      const ty = parseType(T, i + 1);
      const castType = ty ? resolveType(ty.type) : null;
      if (ty && ty.next === c && ctx.known(castType) && castType.n !== 'auto' && (isName(T[c + 1]) || T[c + 1] === '(' || T[c + 1] === '*' || T[c + 1] === '&')) {
        const op = evalChain(c + 1);
        return { type: valueType(castType), end: op.end };
      }
      const inner = evalChain(i + 1);
      return { type: inner.end === c ? inner.type : null, end: c + 1 };
    }
    if (!isIdent(t) || (NOT_NAMES.has(t) && t !== 'this')) return { type: null, end: i + 1 };
    if (t === 'this') {
      const owner = scopes.at(-1)?.thisType;
      return { type: owner ? { n: owner, a: [], ind: true } : null, end: i + 1 };
    }
    // Qualified name: A::B::C
    const segs = [t];
    let p = i + 1;
    while (T[p] === '::' && isIdent(T[p + 1])) { segs.push(T[p + 1]); p += 2; }
    if (segs[0] === 'SDK') segs.shift();
    const last = segs[segs.length - 1];
    // Name<T>(...)
    if (T[p] === '<' && (CASTS.has(last) || GENERIC_RETURNS.has(last))) {
      const r = parseTypeArgs(T, p, 0);
      if (r && T[r.next] === '(' && close[r.next] >= 0) {
        const argumentType = resolveType(r.args[0]);
        const type = (last === 'make_shared' || last === 'make_unique' || SMART_POINTERS.has(last)) && argumentType
          ? { ...unwrap(argumentType), ind: true, smart: true }
          : valueType(argumentType);
        return { type, end: close[r.next] + 1 };
      }
    }
    if (T[p] === '(' && close[p] >= 0) {
      const end = close[p] + 1;
      if (ITERATOR_ALGORITHMS.has(last)) {
        const range = evalChain(p + 1);
        const element = elemOf(range.type) ?? (range.type?.n === 'std_iterator' ? range.type.a[0] : null);
        if (element) {
          bindIteratorAlgorithmLambda(p, close[p], element);
          return { type: { n: 'std_iterator', a: [element], ind: true }, end };
        }
      }
      if (segs.length === 1) {
        const ownerKey = scopes.at(-1)?.methodOwner ?? scopes.at(-1)?.classKey;
        const local = ctx.localType(ownerKey);
        const method = localMethod(local, last);
        if (method.found) return { type: method.type, end };
      }
      if (segs.length >= 2) {
        const cls = segs[segs.length - 2];
        if (ctx.index.has(cls)) {
          if (last === 'GetDefaultObj') return { type: { n: cls, a: [], ind: true }, end };
          return { type: ctx.methodReturn(cls, last), end };
        }
        const local = ctx.localType(segs.slice(0, -1).join('::')) ?? ctx.localType(cls);
        if (local) return { type: local.methods.get(last) ?? local.members.get(last) ?? null, end };
        return { type: namespaceFunction(segs), end };
      }
      return { type: namespaceFunction(segs), end };
    }
    if (segs.length >= 2) {
      const local = ctx.localType(segs.slice(0, -1).join('::')) ?? ctx.localType(segs[segs.length - 2]);
      if (local) return { type: local.members.get(last) ?? null, end: p };
    }
    // A plain name, or a namespace-qualified variable (Ns::Var) found by its last name.
    if (segs.length === 1 || !ctx.index.has(segs[segs.length - 2])) return { type: lookup(last), end: p };
    return { type: null, end: p };
  }

  const functionScope = () => {
    const k = scopes[scopes.length - 1].kind;
    return k === 'block';
  };

  function namespaceFunction(nameParts) {
    const namespaces = (scopes.at(-1)?.namespaceKey ?? '').split('::').filter(Boolean);
    const candidates = [];
    if (namespaces.length) candidates.push([...namespaces, ...nameParts].join('::'));
    candidates.push(nameParts.join('::'));
    if (nameParts.length === 1) candidates.push(nameParts[0]);
    for (const candidate of candidates) if (ctx.funcs.has(candidate)) return ctx.funcs.get(candidate);
    return null;
  }

  function localMethod(local, name) {
    for (let depth = 0; local && depth < 64; depth++) {
      if (local.methods.has(name)) return { found: true, type: local.methods.get(name) };
      const base = ctx.localType(local.base);
      if (base === local) break;
      local = base;
    }
    return { found: false, type: null };
  }

  // A declaration-only file never adds members to a plugin type of the same name.
  const ownsType = (local) => !declOnly || local.fromDecls;

  function declare(name, type) {
    const sc = scopes[scopes.length - 1];
    if (parens.length) { parens[parens.length - 1].set(name, type); return; }
    if (sc.kind === 'class' && sc.typeName) {
      const local = ctx.localType(sc.classKey ?? sc.typeName);
      if (local && !local.ambiguous && ownsType(local)) local.members.set(name, type);
      return;
    }
    sc.syms.set(name, type);
    if (sc.kind !== 'block') addGlobal(ctx.globals, name, type, declOnly);
  }

  function declareAdditionalMembers(start, type) {
    const scope = scopes[scopes.length - 1];
    if (scope.kind !== 'class' || !scope.typeName || parens.length) return;
    let p = start;
    for (; p < T.length && T[p] !== ';' && T[p] !== '{' && T[p] !== '}'; p++) {
      if (['(', '[', '{'].includes(T[p]) && close[p] > p) { p = close[p]; continue; }
      if (T[p] !== ',') continue;
      let n = p + 1;
      let indirect = false;
      while (['*', '&', '&&', 'const'].includes(T[n])) {
        if (T[n] !== 'const') indirect = true;
        n++;
      }
      if (!isName(T[n]) || !['=', '[', ',', ';'].includes(T[n + 1])) continue;
      declare(T[n], { ...type, ind: type?.ind || indirect });
      p = n + 1;
    }
  }

  // `SR_FIELD(T, Class, Member, flags)`, or a plugin's macro over `(Class, Member)`: a
  // PluginField of the member's type, so a later `.In(object)` can be followed.
  function fieldMacroType(i) {
    if (!isName(T[i]) || T[i + 1] !== '(') return null;
    if (T[i] === 'SR_FIELD') {
      const r = parseType(T, i + 2);
      return r ? { n: 'PluginField', a: [r.type], ind: false } : null;
    }
    let p = i + 2;
    if (T[p] === 'SDK' && T[p + 1] === '::') p += 2;
    if (!isName(T[p]) || T[p + 1] !== ',' || !isName(T[p + 2]) || !ctx.index.has(T[p])) return null;
    const m = ctx.findMember(T[p], T[p + 2]);
    const mt = m ? typeFromText(m.text) : null;
    return mt ? { n: 'PluginField', a: [mt], ind: false } : null;
  }

  // A declaration `Type [*&] name` at i. Returns true when it was one.
  function tryDeclaration(i) {
    const r = parseType(T, i);
    if (!r) return false;
    const rawType = r.type;
    const isAuto = rawType.n === 'auto';
    const ty = resolveType(rawType, new Set(), enclosingMethodOwner(i));
    // A PascalCase type that is not a game type (the plugin's own or the Plugin SDK's) is
    // recorded as unresolved. Only a source declaration proves that a type is plugin-owned.
    const opaque = !!ty && !isAuto && !ctx.known(ty) && !BUILTIN_TYPES.has(ty.n);
    if (opaque && !/^[A-Z]/.test(ty.n)) return false;
    const name = T[r.next];
    if (!isName(name)) return false;
    const follow = T[r.next + 1];
    if (!['=', ';', ',', ')', '[', '{', '(', ':'].includes(follow)) return false;
    if (opaque && !['=', ';', '{', ',', ')'].includes(follow)) return false;
    let type;
    if (opaque) {
      type = { n: ty.n, a: [], ind: false };
    } else if (isAuto) {
      if (follow === '=') type = fieldMacroType(r.next + 2) ?? evalChain(r.next + 2).type;
      else if (follow === ':') type = elemOf(evalChain(r.next + 2).type);
      else if ((follow === ')' || follow === ',') && lambdaParameterTypes.has(i)) type = lambdaParameterTypes.get(i);
      else if (follow === '(') type = null;
      else return false;
    } else if (!ty) {
      type = null;
    } else {
      type = valueType(ty);
      if (!ty.ind && !CONTAINERS.has(ty.n) && !UNWRAP.has(ty.n) && ctx.isGameStruct(ty.n)) {
        report('byvalue', i, `${ty.n} ${name}`, { struct: ty.n });
      }
    }
    // A function declaration or definition: remember its return type.
    if (follow === '(' && !functionScope() && !parens.length && ty) {
      let methodType = valueType(ty);
      if (isAuto && close[r.next + 1] >= 0 && T[close[r.next + 1] + 1] === '->') {
        const trailing = parseType(T, close[r.next + 1] + 2);
        if (trailing) methodType = valueType(resolveType(trailing.type, new Set(), enclosingMethodOwner(i)));
      }
      const classScope = scopes.at(-1)?.kind === 'class' ? scopes.at(-1) : null;
      if (classScope) {
        const local = ctx.localType(classScope.classKey ?? classScope.typeName);
        if (local && !local.ambiguous && ownsType(local)) local.methods.set(name, methodType);
      }
      else {
        const namespaces = scopes.at(-1)?.namespaceKey?.split('::').filter(Boolean) ?? [];
        addGlobal(ctx.funcs, [...namespaces, name].join('::'), methodType, declOnly);
      }
    } else {
      declare(name, type);
      if (follow === ',' || follow === '=') declareAdditionalMembers(r.next + 1, type);
    }
    return true;
  }

  const isDeclName = (k) => declNames.has(k);
  const liveElementIndex = prepareLiveElementIndex(T, close, ctx.liveSized);
  const steppedLiveCache = new Map();

  // The token index assigns each use to its outermost enclosing ElementAt call.
  function inLiveElementAt(k, specs) {
    const root = liveElementIndex.rootAt[k];
    if (root < 0) return false;
    const passed = liveElementIndex.calls[root].specs;
    for (const spec of specs) if (passed.has(spec)) return true;
    return false;
  }

  // Whether the pre-indexed statement reads `<spec>.resolvedSize`.
  function inResolvedSizeStatement(k, specs) {
    const resolved = stmtInfo.get(stmtStart[k])?.resolvedSize;
    if (!resolved) return false;
    for (const spec of specs) if (resolved.has(spec)) return true;
    return false;
  }

  // A TArray mention of a struct with an SR_SIZE spec is live when it is itself an
  // argument of such an ElementAt, or declares a variable that is stepped by that spec
  // at least once and never indexed (arr[i]), iterated, aliased or read through a
  // pointer to its elements (GetData(), begin()) outside such a step. Num(), null
  // tests and passing it on are not strides.
  function steppedLive(i, r, struct) {
    const specs = ctx.liveSized.get(struct);
    if (!specs) return false;
    if (inLiveElementAt(i, specs)) return true;
    const name = T[r.next];
    if (!isIdent(name) || NOT_NAMES.has(name)) return false;
    const cacheKey = `${name}\0${[...specs].sort().join('\0')}`;
    if (steppedLiveCache.has(cacheKey)) return steppedLiveCache.get(cacheKey);
    let live = 0;
    for (const k of uses.get(name) ?? []) {
      if (k === r.next || isDeclName(k) || ['.', '->', '::'].includes(T[k - 1])) continue;
      const indexed = T[k + 1] === '[' || (T[k + 1] === ')' && T[k + 2] === '[' && T[k - 1] === '*');
      if (!indexed && (inLiveElementAt(k, specs) || inResolvedSizeStatement(k, specs))) { live++; continue; }
      const member = (T[k + 1] === '.' || T[k + 1] === '->') && T[k + 2];
      const alias = (T[k + 1] === ';' || T[k + 1] === ',') && (T[k - 1] === '=' || (T[k - 1] === '*' && T[k - 2] === '='));
      const iterated = T[k - 1] === ':' && T[k + 1] === ')';
      if (indexed || alias || iterated || (member && member !== 'Num' && member !== 'IsValidIndex')) {
        steppedLiveCache.set(cacheKey, false);
        return false;
      }
    }
    const result = live > 0;
    steppedLiveCache.set(cacheKey, result);
    return result;
  }

  function checkContainer(i) {
    const r = parseType(T, i);
    if (!r || !CONTAINERS.has(r.type.n)) {
      if (CONTAINERS.has(T[i]) && T[i + 1] === '<') {
        for (let p = i + 2; p < T.length && ![';', '{', '}'].includes(T[p]); p++) {
          if (T[p] !== 'decltype') continue;
          const owner = decltypeGameOwner(p);
          if (owner && ctx.isGame(owner)) report('stride', i, `${T[i]}<decltype(${owner}::member)>`, { struct: owner });
          break;
        }
      }
      return;
    }
    const walk = (t) => {
      const pointerWrapper = UNWRAP.has(t.n) || t.n === 'TSubclassOf';
      for (const a of t.a) {
        const liveTArrayStep = t === r.type && r.type.n === 'TArray' && !a.ind &&
          ctx.isGameStruct(a.n) && steppedLive(i, r, a.n);
        if (!pointerWrapper && !a.ind && ctx.isGameStruct(a.n) && !liveTArrayStep) {
          report('stride', i, `${t.n}<${a.n}>`, { struct: a.n });
        }
        walk(a);
      }
    };
    walk(r.type);
  }

  function decltypeType(i) {
    if (T[i] !== 'decltype' || T[i + 1] !== '(' || close[i + 1] < 0) return null;
    const start = i + 2;
    const end = close[i + 1];
    let p = start;
    if (T[p] === 'SDK' && T[p + 1] === '::') p += 2;
    const cls = T[p];
    if (ctx.index.has(cls) && T[p + 1] === '::' && isIdent(T[p + 2]) && p + 3 === end) {
      const field = ctx.findMember(cls, T[p + 2]);
      if (field) return typeFromText(field.text);
    }
    const expression = evalChain(start);
    return expression.end === end ? expression.type : null;
  }

  function decltypeGameOwner(i) {
    if (T[i] !== 'decltype' || T[i + 1] !== '(' || close[i + 1] < 0) return null;
    const start = i + 2;
    let p = start;
    if (T[p] === 'SDK' && T[p + 1] === '::') p += 2;
    if (ctx.index.has(T[p]) && T[p + 1] === '::') {
      const field = ctx.findMember(T[p], T[p + 2]);
      const fieldType = field ? typeFromText(field.text) : null;
      return fieldType && ctx.isGameStruct(fieldType.n) ? fieldType.n : T[p];
    }
    const base = evalPrimary(start);
    if (!base.type || !ctx.isGame(base.type.n) || !['->', '.'].includes(T[base.end])) return null;
    const expression = evalChain(start);
    return expression.type && ctx.isGameStruct(expression.type.n) ? expression.type.n : base.type.n;
  }

  function checkSizeOf(i) {
    const t = T[i];
    if (T[i + 1] !== '(' || close[i + 1] < 0) return;
    const c = close[i + 1];
    for (let p = i + 2; p < c; p++) {
      if (T[p] !== 'decltype') continue;
      const owner = decltypeGameOwner(p);
      if (owner && ctx.isGame(owner)) { report('sizeof', i, `${t}(${owner})`, { struct: owner }); return; }
    }
    if (t === 'offsetof') {
      const r = parseType(T, i + 2);
      if (r && ctx.isGame(r.type.n)) report('sizeof', i, `offsetof(${r.type.n}, ${T[r.next + 1] ?? ''})`, { struct: r.type.n });
      return;
    }
    const queryType = T[i + 2] === 'decltype' && close[i + 3] === c - 1 ? decltypeType(i + 2) : null;
    const r = queryType ? null : parseType(T, i + 2);
    let name = null;
    if (queryType && ctx.index.has(queryType.n)) name = queryType.n;
    else if (r && r.next === c && ctx.index.has(r.type.n)) name = r.type.n;
    else {
      const e = evalChain(i + 2);
      if (e.end === c && e.type && ctx.index.has(e.type.n)) name = e.type.n;
    }
    if (name && ctx.isGame(name)) report('sizeof', i, `${t}(${name})`, { struct: name });
  }

  function checkOffset(i) {
    // T[i] is a number.
    const num = T[i];
    const prev = T[i - 1];
    const hex = /^0[xX]/.test(num);
    const value = hex ? parseInt(num.replace(/'/g, '').replace(/[uUlL]+$/, ''), 16) : NaN;
    const start = stmtStart[i];
    const end = stmtEnd[i];
    const info = stmtInfo.get(start);
    // named offset constant: constexpr ... kFooOffset = 56;
    if (prev === '=' && /^(?:0[xX][0-9a-fA-F]+|\d+)[uUlL]*$/.test(num) && /(?:^|[a-z_])(?:Off|Offset|OFFSET|Rva|RVA|Addr|Address)$/.test(T[i - 2] ?? '') && info?.hasConst) {
      if (value === 0 || (!hex && Number(num.replace(/[uUlL]+$/, '')) === 0)) return;
      report('offset', i, `${T[i - 2]} = ${num}`);
      return;
    }
    if (!hex) return;
    if (value === 0) return;
    // hard address: a cast of a large literal to a pointer or pointer-sized integer
    if (value >= 0x10000 && (prev === '(' || prev === ')') && (isPointerAddressCast(i) || isWideIntegerCast(i))) {
      report('offset', i, `address ${num}`);
      return;
    }
    // base + 0x38, base - 0x10 in a pointer-ish statement
    if ((prev === '+' || prev === '-') && (isName(T[i - 2]) || T[i - 2] === ')' || T[i - 2] === ']')) {
      if (info?.pointerish) report('offset', i, T.slice(Math.max(start, i - 7), Math.min(end, i + 2)).join(' '));
    }
  }

  // The named cast whose operand is the literal at i, also when the literal sits in extra parentheses.
  function namedCastOperand(i) {
    const cast = castAt[i];
    if (!cast) return null;
    for (let s = cast.argStart; s < i; s++) if (T[s] !== '(' || close[s] !== i + (i - s)) return null;
    return cast;
  }

  function isPointerAddressCast(i) {
    if (T[i - 1] !== '(' && T[i - 1] !== ')') return false;
    const namedCast = namedCastOperand(i);
    if (namedCast) return targetCanHoldAddress(namedCast.type, namedCast.kind, namedCast.text);
    // C-style cast: (Type*)value or (std::uintptr_t)value.
    if (T[i - 1] === '(' && T[i - 2] === ')') {
      const open = close[i - 2];
      if (open >= 0) {
        const target = parseType(T, open + 1);
        if (target && target.next === i - 2) return targetCanHoldAddress(target.type, null, T.slice(open + 1, i - 2).join(' '));
      }
    }
    if (T[i - 1] === ')') {
      const open = close[i - 1];
      if (open < 0) return false;
      const target = parseType(T, open + 1);
      return !!target && target.next === i - 1 && targetCanHoldAddress(target.type, null, T.slice(open + 1, i - 1).join(' '));
    }
    // Functional cast: Type*(value) / uintptr_t(value).
    const castStart = i - 2;
    if (castStart >= 0 && isIdent(T[castStart])) {
      const target = parseType(T, castStart);
      if (target && target.next === i - 1) {
        if (isIdent(T[castStart - 1]) && /^[A-Z]/.test(T[castStart - 1]) && /^[a-z]/.test(T[castStart])) return false;
        return targetCanHoldAddress(target.type, null, T.slice(castStart, i - 1).join(' '));
      }
    }
    return false;
  }

  function isWideIntegerCast(i) {
    const namedCast = namedCastOperand(i);
    if (namedCast) return isWideIntegerTarget(namedCast.type, namedCast.text);
    if (T[i - 1] === ')' && close[i - 1] >= 0) {
      const open = close[i - 1];
      const target = parseType(T, open + 1);
      if (target?.next === i - 1) return isWideIntegerTarget(target.type, T.slice(open + 1, i - 1).join(' '));
    }
    return false;
  }

  function isWideIntegerTarget(type, text = '') {
    const normalized = text.replace(/\s/g, '');
    return (INTEGER_BITS.get(text) ?? INTEGER_BITS.get(type?.n) ?? 0) > 32 || POINTER_SIZED_INTEGERS.has(normalized) ||
      POINTER_SIZED_INTEGERS.has(type?.n);
  }

  function targetCanHoldAddress(type, castKind, text = '') {
    if (type.ind || POINTER_SIZED_INTEGERS.has(type.n) || isWideIntegerTarget(type, text)) return true;
    if ((INTEGER_BITS.get(text) ?? INTEGER_BITS.get(type.n) ?? 0) > 0) return false;
    // Unknown cast targets can be function-pointer typedefs or platform-sized aliases.
    // The literal still has to appear inside an explicit cast expression.
    return castKind === 'reinterpret_cast';
  }

  const prevIsValueEnd = (i) => {
    const p = T[i - 1];
    return p !== undefined && ((isIdent(p) && !NOT_NAMES.has(p)) || p === ')' || p === ']' || isNumber(p));
  };

  function methodDefinitionAt(start, end, parent) {
    if (['if', 'else', 'for', 'while', 'switch', 'catch', 'do'].includes(T[start])) return null;
    for (let open = start; open < end; open++) {
      if (T[open] !== '(' || close[open] <= open || close[open] >= end) continue;
      const methodIndex = open - 1;
      const methodName = T[methodIndex];
      if (!isName(methodName) || ['noexcept', 'decltype', 'alignas', 'requires'].includes(methodName)) continue;
      if (T[methodIndex - 1] === '::') {
        // The prepass owns qualified-declaration recognition. Reuse its
        // indexed result here instead of reparsing the qualifier backward.
        const declaration = qualifiedMethodAt[methodIndex];
        if (!declaration || declaration.open !== open) continue;
        const rawOwner = declaration.owner;
        const namespaceKey = parent.namespaceKey ?? '';
        const owner = namespaceKey && rawOwner !== namespaceKey && !rawOwner.startsWith(`${namespaceKey}::`)
          ? `${namespaceKey}::${rawOwner}` : rawOwner;
        if (!ctx.localType(owner) && collect) forwardTypeRefs.add(owner);
        return { owner, methodName, open, close: close[open], qualified: true };
      }
      if (parent.kind === 'class' && parent.classKey) {
        return { owner: parent.classKey, methodName, open, close: close[open], qualified: false };
      }
    }
    return null;
  }

  function recordQualifiedMethodReturn(info, start, end) {
    if (!collect || !info?.qualified) return;
    const local = ctx.localType(info.owner);
    if (!local || local.ambiguous) return;
    let returnType = parseType(T, start);
    if (!returnType) return;
    let arrow = -1;
    for (let p = info.close + 1; p < end; p++) if (T[p] === '->') { arrow = p; break; }
    if (returnType.type.n === 'auto' && arrow >= 0) returnType = parseType(T, arrow + 1);
    if (!returnType) return;
    local.methods.set(info.methodName, valueType(resolveType(returnType.type, new Set(), info.owner)));
  }

  for (let i = 0; i < T.length; i++) {
    const t = T[i];
    if (t === '(') parens.push(new Map());
    else if (t === ')') { if (parens.length) { const done = parens.pop(); if (done.size || !lastParen) lastParen = done; } }
    else if (t === '{') {
      let prev = i - 1;
      while (prev >= stmtStart[i] && ['const', 'noexcept', 'override', 'final', 'mutable', 'try'].includes(T[prev])) prev--;
      const parent = scopes.at(-1);
      let kind = 'block';
      let syms = new Map();
      const headStart = stmtStart[i];
      const head = T.slice(headStart, i);
      if (T[prev] === ')' && lastParen) syms = lastParen;
      if (head.includes('namespace')) kind = 'namespace';
      else if (head.some((x, j) => (x === 'class' || x === 'struct' || x === 'union') && head[j - 1] !== 'enum')) kind = 'class';
      const methodInfo = kind === 'block' ? methodDefinitionAt(headStart, i, parent) : null;
      recordQualifiedMethodReturn(methodInfo, headStart, i);
      let typeName = null;
      if (kind === 'class') {
        let typeIndex = -1;
        for (let j = head.length - 1; j >= 0; j--) {
          if (['class', 'struct', 'union'].includes(head[j]) && head[j - 1] !== 'enum' && head[j - 1] !== '<' && head[j - 1] !== ',') { typeIndex = j; break; }
        }
        const typeHeader = typeIndex >= 0 ? head.slice(typeIndex + 1) : [];
        const colon = typeHeader.indexOf(':');
        const typeParts = typeHeader.slice(0, colon >= 0 ? colon : typeHeader.length).filter((token) => isName(token) && !['final', 'alignas', '__declspec'].includes(token));
        typeName = typeParts.at(-1) ?? null;
      }
      let namespaceName = null;
      if (kind === 'namespace') {
        const ns = head.indexOf('namespace');
        namespaceName = head.slice(ns + 1).join('');
      }
      const namespaceKey = kind === 'namespace'
        ? [parent.namespaceKey, namespaceName].filter(Boolean).join('::') : parent.namespaceKey;
      const classKey = kind === 'class'
        ? [parent.classKey ?? parent.namespaceKey, typeName].filter(Boolean).join('::') : parent.classKey;
      let methodOwner = methodInfo?.owner ?? parent.methodOwner ?? null;
      let pendingMethodOwner = parent.pendingMethodOwner ?? null;
      const isLambdaBody = T[prev] === ')' && close[prev] >= 0 && T[close[prev] - 1] === ']';
      if (pendingMethodOwner && !isLambdaBody && !methodInfo) {
        methodOwner = pendingMethodOwner;
        parent.pendingMethodOwner = null;
        pendingMethodOwner = null;
      }
      const thisType = kind === 'class' ? classKey : methodOwner ?? parent.thisType;
      const isConstructor = methodInfo && methodInfo.methodName === methodInfo.owner.split('::').at(-1);
      const hasInitializerList = isConstructor && T.slice(methodInfo.close + 1, i).some((token) => token === ':');
      const isBracedInitializer = hasInitializerList && isName(T[prev]) && T[prev] !== 'final';
      if (isBracedInitializer && !parent.pendingMethodOwner) {
        parent.pendingMethodOwner = methodInfo.owner;
        pendingMethodOwner = methodInfo.owner;
      }
      scopes.push({ kind, syms, aliases: new Map(), namespaceAliases: new Map(), typeName, thisType,
        namespaceName, namespaceKey, classKey, methodOwner, pendingMethodOwner });
      lastParen = null;
    } else if (t === '}') { if (scopes.length > 1) scopes.pop(); }
    else if (t === ';') lastParen = null;

    if (collect && !declOnly && t === 'SR_SIZE' && T[i + 1] === '(' && T[i - 1] === '=' && isIdent(T[i - 2])) {
      let p = i + 2;
      if (T[p] === 'SDK' && T[p + 1] === '::') p += 2;
      if (isIdent(T[p])) {
        if (!ctx.liveSized.has(T[p])) ctx.liveSized.set(T[p], new Set());
        ctx.liveSized.get(T[p]).add(T[i - 2]);
      }
    }

    if (t === 'SR_SIZE_CHECK' && T[i + 1] === '(') {
      let p = i + 2;
      if (T[p] === 'SDK' && T[p + 1] === '::') p += 2;
      if (isIdent(T[p]) && !declOnly) ctx.sizeChecked.add(T[p]);
    }

    if (t === 'namespace') parseNamespaceAlias(i);
    if (t === 'using' || t === 'typedef') parseAlias(i);

    if (t === 'decltype' && close[i + 1] >= 0) {
      const owner = decltypeGameOwner(i);
      const name = T[close[i + 1] + 1];
      if (owner && isName(name) && [';', '{', '='].includes(T[close[i + 1] + 2])) {
        report('byvalue', i, `decltype(${owner}::member) ${name}`, { struct: owner });
      }
    }

    if (registerTypes && ['struct', 'class', 'union'].includes(t) && !['<', ','].includes(T[i - 1]) && isName(T[i + 1])) {
      let end = i + 1;
      while (end < T.length && !['{', ';'].includes(T[end])) end++;
      if (T[end] === '{') {
      const preBase = T.slice(i + 1, end);
      const colon = preBase.indexOf(':');
      const head = colon >= 0 ? preBase.slice(0, colon) : preBase;
      const specialization = head.indexOf('<'); // template arguments are not the name: struct Gen<T, char> {
      const nameParts = (specialization >= 0 ? head.slice(0, specialization) : head).filter((token) => isName(token) && !['final', 'alignas', '__declspec'].includes(token));
      const name = nameParts.at(-1) ?? T[i + 1];
      const qualifiedName = qualifiedLocalName(name);
      let qualified = ctx.localTypesQualified.get(qualifiedName);
      // A plugin type wins over a declaration-only type of the same name: the latter is ignored.
      const shadowed = declOnly && qualified && !qualified.fromDecls;
      if (!shadowed) {
      if (!qualified) {
        qualified = { members: new Map(), methods: new Map(), definitions: 0, ambiguous: false, base: null, fromDecls: declOnly };
        ctx.localTypesQualified.set(qualifiedName, qualified);
      }
      else {
        qualified.ambiguous = true;
        qualified.members.clear();
        qualified.methods.clear();
      }
      qualified.definitions++;
      if (colon >= 0) {
        const base = preBase.slice(colon + 1).find((token) => isName(token) && !['public', 'private', 'protected', 'virtual'].includes(token));
        if (base) qualified.base = base;
      }
      const unqualified = ctx.localTypes.get(name);
      if (!unqualified) ctx.localTypes.set(name, qualified);
      else if (unqualified !== qualified && !(declOnly && !unqualified.fromDecls)) {
        if (!unqualified.ambiguous) ctx.localTypes.set(name, { members: new Map(), methods: new Map(), definitions: 2, ambiguous: true, base: null, fromDecls: declOnly });
      }
      }
      }
    }
    if (t === 'reinterpret_cast' && T[i + 1] === '<') {
      const r = parseTypeArgs(T, i + 1, 0);
      if (r && ctx.localTypes.has(r.args[0].n) && !ctx.localTypes.get(r.args[0].n).fromDecls) report('overlay', i, `reinterpret_cast<${r.args[0].n}*>`, { struct: r.args[0].n });
    }

    if (isNumber(t)) { checkOffset(i); continue; }
    if (!isIdent(t) && t !== '(') continue;
    if (t === 'sizeof' || t === 'alignof' || t === 'offsetof') { checkSizeOf(i); continue; }
    if (T[i - 1] === '::' && CONTAINERS.has(t) && T[i + 1] === '<') checkContainer(i);
    if (T[i - 1] === '.' || T[i - 1] === '->' || T[i - 1] === '::') continue;

    if (isIdent(t)) {
      if (CONTAINERS.has(t) && T[i + 1] === '<') checkContainer(i);
      const isAlias = ctx.aliases.has(t) || scopes.some((scope) => scope.aliases.has(t));
      const declared = (ctx.index.has(t) || WRAPPER_NAMES.has(t) || ctx.localTypes.has(t) || isAlias || BUILTIN_TYPES.has(t) || QUAL.has(t) || t === 'SDK' || t === 'std' || t === 'auto' || /^[A-Z]/.test(t)) && tryDeclaration(i);
      void declared;
    }
    if (t === '(' && prevIsValueEnd(i)) continue;
    evalChain(i);
  }
  return { findings, unresolved, forwardTypeRefs };
}

// ---- params structs passed to ProcessEvent --------------------------------

// `params`: a local of a game parameters struct (`Params::X` or `SDK::Params::X`, X one of the
// Game SDK's *_parameters.hpp structs) passed by address to ProcessEvent or a helper named like
// it (ProcessEvent, CallFunction, Invoke, InvokeUFunctionByName, InvokeResolvedUFunction, or any
// name ending in ProcessEvent). ProcessEvent copies the live ParmsSize bytes to and from that
// variable, so a build that grew the function's parameters reads and writes past it. One finding
// per local, at its first call. The local needs its own guard: an `if` or `while` condition (or
// the left side of `&&` or `?` in the call's own statement) that
//   - compares the live size (ParmsSize, or a loader row's resolvedSize) with sizeof of that
//     struct or local, or with the `.size` of the same row, or
//   - calls PluginMap::ParamsMatch on a row of that struct,
// and either the `if` body leaves (return, continue, break, throw, goto) with the guard in a
// block that also holds the call, or the call is inside the guarded body. The operator is read
// for direction: `==` guards the body, `!=` guards what follows an early exit.
// A static_assert on sizeof is not a guard: it checks the compiled struct against itself.
// A plugin's own struct is never reported: only the SDK's parameters struct names count, and
// only with the Params:: qualifier. Limits are listed in PluginDevelopment.md (Rule 3).
const PROCESS_EVENT_CALL = /ProcessEvent$|^(?:CallFunction|Invoke|InvokeUFunctionByName|InvokeResolvedUFunction)$/;
const CONTROL_KEYWORDS = new Set(['if', 'for', 'while', 'switch', 'catch', 'sizeof', 'alignof', 'decltype', 'return']);
const EXIT_WORDS = new Set(['return', 'continue', 'break', 'throw', 'goto']);

// `operator()(..) {` and `operator==(..) {`: the name before the parameter list is punctuation.
function isOperatorName(T, open) {
  for (let k = open - 1; k >= 0 && k >= open - 4; k--) {
    if (T[k] === 'operator') return true;
    if (isIdent(T[k])) return false;
  }
  return false;
}

// Whether the `{` at tokens[i] opens a function body: it follows a `)` whose `(` follows a name
// (or `]`, a lambda, or an operator), allowing const, noexcept, override, final and a trailing
// return type.
function opensFunctionBody(T, close, i) {
  let j = i - 1;
  for (let guard = 0; guard < 40 && j >= 0; guard++) {
    const t = T[j];
    if (t === ')') {
      const open = close[j];
      if (open <= 0) return false;
      const before = T[open - 1];
      if (before === 'noexcept' || before === 'throw') { j = open - 2; continue; }
      return (isIdent(before) && !CONTROL_KEYWORDS.has(before)) || before === ']' || before === '>' || isOperatorName(T, open);
    }
    if (t === 'const' || t === 'volatile' || t === 'noexcept' || t === 'override' || t === 'final' || t === '&' || t === '&&') { j--; continue; }
    if (isIdent(t) || t === '::' || t === '<' || t === '>' || t === '*' || t === ',') {
      // A trailing return type: walk back to its `->`.
      let k = j;
      while (k >= 0 && k > j - 12 && T[k] !== '->' && T[k] !== ';' && T[k] !== '{' && T[k] !== '}') k--;
      if (k >= 0 && T[k] === '->') { j = k - 1; continue; }
    }
    return false;
  }
  return false;
}

// `Row = SR_PARAMS_SIZE(Class, Function)`: the row's name and the struct it sizes, so a guard on
// a row clears only the locals of that struct. Collected over the plugin's files.
export function collectParamsRows(tokens, rows) {
  const { text: T } = tokens;
  for (let i = 2; i + 5 < T.length; i++) {
    if (T[i] !== 'SR_PARAMS_SIZE' || T[i + 1] !== '(' || T[i - 1] !== '=' || !isName(T[i - 2])) continue;
    if (isName(T[i + 2]) && T[i + 3] === ',' && isName(T[i + 4]) && T[i + 5] === ')') rows.set(T[i - 2], `${T[i + 2]}_${T[i + 4]}`);
  }
  return rows;
}

export function findParamsCalls(tokens, file, paramsStructs, rows = new Map()) {
  if (!paramsStructs || !paramsStructs.size) return [];
  const { text: T, line: L, close } = tokens;
  const n = T.length;
  const bodies = [];
  for (let i = 0; i < n; i++) {
    if (T[i] !== '{' || close[i] < 0) continue;
    if (opensFunctionBody(T, close, i)) { bodies.push([i, close[i]]); i = close[i]; }
  }
  const findings = [];
  for (const [start, end] of bodies) {
    // Declarations: [[::] SDK ::] Params :: X declarator {, declarator} ;  and  auto name = Params::X{...}
    const locals = [];
    const blocks = [];
    for (let i = start + 1; i < end; i++) {
      const t = T[i];
      if (t === '{' && close[i] > i) { blocks.push(i); continue; }
      if (t === '}') { blocks.pop(); continue; }
      if (t !== 'Params' || T[i + 1] !== '::' || !paramsStructs.has(T[i + 2])) continue;
      let cs = i;
      if (T[i - 1] === '::') {
        if (T[i - 2] !== 'SDK') continue; // Other::Params::X is not the game's
        cs = i - 2;
        if (T[cs - 1] === '::') { if (isIdent(T[cs - 2])) continue; cs--; }
      }
      const struct = T[i + 2];
      const scopeStart = blocks.length ? blocks.at(-1) : start;
      const scopeEnd = blocks.length ? close[blocks.at(-1)] : end;
      const j = i + 3;
      if ((T[j] === '{' || T[j] === '(') && close[j] > 0 && T[cs - 1] === '=' && isName(T[cs - 2]) &&
          (T[cs - 3] === 'auto' || (T[cs - 3] === 'const' && T[cs - 4] === 'auto'))) {
        locals.push({ struct, name: T[cs - 2], arr: false, declEnd: close[j] + 1, scopeStart, scopeEnd });
        continue;
      }
      const names = [];
      let k = j, ok = false;
      for (;;) {
        if (!isName(T[k])) break;
        const name = T[k++];
        let arr = false;
        while (T[k] === '[' && close[k] > 0) { arr = true; k = close[k] + 1; }
        if ((T[k] === '{' || T[k] === '(') && close[k] > 0) k = close[k] + 1;
        else if (T[k] === '=') {
          k++;
          while (k < end && T[k] !== ',' && T[k] !== ';') k = (T[k] === '(' || T[k] === '[' || T[k] === '{') && close[k] > 0 ? close[k] + 1 : k + 1;
        }
        names.push({ name, arr });
        if (T[k] === ',') { k++; continue; }
        ok = T[k] === ';';
        break;
      }
      if (!ok) continue;
      for (const d of names) locals.push({ struct, name: d.name, arr: d.arr, declEnd: k, scopeStart, scopeEnd });
    }
    for (const local of locals) {
      // The first call in the local's block that passes it.
      let callAt = -1;
      for (let i = local.declEnd; i < local.scopeEnd && callAt < 0; i++) {
        if (!PROCESS_EVENT_CALL.test(T[i] ?? '') || T[i + 1] !== '(' || close[i + 1] < 0) continue;
        for (let k = i + 2; k < close[i + 1]; k++) {
          if (T[k] !== local.name) continue;
          const prev = T[k - 1];
          if (prev === '.' || prev === '->' || prev === '::') continue;
          if (T[k + 1] === '.' || T[k + 1] === '->' || (T[k + 1] === '[' && !local.arr)) continue;
          callAt = i; break;
        }
      }
      if (callAt < 0) continue;
      if (isGuarded(T, close, rows, local, callAt)) continue;
      findings.push({ file, line: L[callAt], kind: 'params', what: `Params::${local.struct} ${local.name}`, struct: local.struct });
    }
  }
  return findings;
}

// What [a, b) says about the live size of `local`'s struct: null when it guards nothing, else
// { good } where good is true when the text holds when the size fits, false when it holds when
// the size does not fit, null when the operator does not say.
function conditionGuard(T, close, rows, local, a, b) {
  const sameRow = (row) => !rows.has(row) || rows.get(row) === `${local.struct}`;
  let live = false, sized = false, compared = false;
  const liveRows = new Set(), sizeRows = new Set();
  const ops = new Set();
  let match = null;
  for (let k = a; k < b; k++) {
    const t = T[k];
    if (t === 'ParmsSize') live = true;
    else if (t === 'resolvedSize') { live = true; if ((T[k - 1] === '.' || T[k - 1] === '->') && isName(T[k - 2])) liveRows.add(T[k - 2]); }
    else if (t === 'size' && (T[k - 1] === '.' || T[k - 1] === '->') && isName(T[k - 2])) sizeRows.add(T[k - 2]);
    else if (t === 'sizeof' && T[k + 1] === '(' && close[k + 1] > 0) {
      for (let m = k + 2; m < close[k + 1]; m++) if (T[m] === local.name || (T[m] === local.struct && T[m - 1] === '::' && T[m - 2] === 'Params')) sized = true;
    } else if (t === 'ParamsMatch' && T[k + 1] === '(') {
      if (sameRow(T[k + 2])) {
        let p = k - 1;
        if (T[p] === '::' && isIdent(T[p - 1])) p -= 2;
        match = { good: T[p] !== '!' };
      }
    } else if (t === '=' && T[k + 1] === '=') { compared = true; ops.add('eq'); k++; }
    else if (t === '!' && T[k + 1] === '=') { compared = true; ops.add('ne'); k++; }
    else if (t === '<' || t === '>') { compared = true; ops.add('rel'); }
  }
  if (match) return match;
  const ownSize = [...liveRows].some((r) => sizeRows.has(r) && sameRow(r));
  if (!(compared && live && (sized || ownSize))) return null;
  if (ops.size === 1 && ops.has('eq')) return { good: true };
  if (ops.size === 1 && ops.has('ne')) return { good: false };
  return { good: null };
}

function isGuarded(T, close, rows, local, callAt) {
  const { scopeStart, scopeEnd } = local;
  for (let g = scopeStart; g < callAt; g++) {
    if ((T[g] !== 'if' && T[g] !== 'while') || T[g + 1] !== '(' || close[g + 1] < 0) continue;
    const ce = close[g + 1];
    const info = conditionGuard(T, close, rows, local, g + 2, ce);
    if (!info) continue;
    const bs = ce + 1;
    let be;
    if (T[bs] === '{' && close[bs] > 0) be = close[bs];
    else {
      be = bs;
      while (be < scopeEnd && T[be] !== ';') be = (T[be] === '(' || T[be] === '[' || T[be] === '{') && close[be] > 0 ? close[be] + 1 : be + 1;
    }
    if (callAt > bs && callAt <= be) { if (info.good !== false) return true; continue; }
    if (callAt <= be || info.good === true) continue;
    let leaves = false;
    for (let k = bs; k <= be; k++) if (EXIT_WORDS.has(T[k])) leaves = true;
    if (!leaves) continue;
    // The guard's block must still be open at the call.
    let depth = 0;
    for (let k = be + 1; k < callAt && depth >= 0; k++) depth += T[k] === '{' ? 1 : T[k] === '}' ? -1 : 0;
    if (depth >= 0) return true;
  }
  // `size == sizeof(x) && Call(..)` and `size == sizeof(x) ? Call(..) : ..` in the call's own statement.
  let ss = callAt - 1;
  while (ss > scopeStart && T[ss] !== ';' && T[ss] !== '{' && T[ss] !== '}') ss--;
  let chained = false;
  for (let k = ss; k < callAt; k++) if (T[k] === '?' || (T[k] === '&' && T[k + 1] === '&')) chained = true;
  if (chained) {
    const info = conditionGuard(T, close, rows, local, ss + 1, callAt);
    if (info && info.good !== false) return true;
  }
  return false;
}

// ---- byte patterns handed to a scan helper with no version map key ---------

// `pattern`: a byte pattern (an IDA-style hex string, `48 89 5C 24 ?? 57`, four bytes or more,
// `?` or `??` for a wildcard) that reaches a raw scan helper. REPORT ONLY for now: the findings
// are printed and counted on their own, never fail the check in any mode and never use the
// allow-list. They will be enforced once plugin owners have moved their patterns to the version
// map. What counts, as text (this reads the source, not a compiled program):
//   - the pattern is a string literal (adjacent literals join), or a constant this plugin declares
//     as one (`const char* kX = "..";`, `constexpr char kX[] = ".."`, `#define X ".."`, or an array
//     of them), and
//   - it is an argument of ResolveRequired, ResolveOptional, ResolveRequiredInModule,
//     ResolveOptionalInModule, ResolveRequiredUnique, ResolveOptionalUnique,
//     FindAllPatternsInMainModule or FindAllPatternsInModule, or it is assigned to the
//     `.pattern` (or `->pattern`) of a PluginScanRequest, or it is the argument of a function
//     of the plugin's own that passes that parameter on to one of these, in the same way.
// "No version map key" means: the request does not name a map key. The helpers above never do.
// A `.pattern` assignment has a key when its function also mentions PLUGIN_SCAN_FLAG_MAP_KEY
// (a file-scope request: anywhere in the file). PluginMap::Function, FunctionAs, Global, Site and
// Request always carry a key, so a pattern passed to them is that lookup's own fallback and is
// not reported. Lines the dev-fallback macro blanks, and comments, are never read.
// Limits: a pattern kept in a table row, a struct member or a call result is not followed.
const BYTE_PATTERN_TOKEN = /^(?:[0-9A-Fa-f]{2}|\?{1,2})$/;
const PATTERN_HELPERS = new Set(['ResolveRequired', 'ResolveOptional', 'ResolveRequiredInModule', 'ResolveOptionalInModule',
  'ResolveRequiredUnique', 'ResolveOptionalUnique', 'FindAllPatternsInMainModule', 'FindAllPatternsInModule']);

export function isBytePattern(s) {
  const parts = s.trim().split(/\s+/);
  return parts.length >= 4 && parts.every((p) => BYTE_PATTERN_TOKEN.test(p)) && parts.some((p) => p.length === 2 && p !== '??');
}

// Comments become spaces (newlines kept); strings stay; char literal contents become spaces.
// A raw string R"d(...)d" becomes an ordinary string token (its newlines move behind it, so
// line numbers after it still match), as stripNonCode reads it.
export function stripCommentsKeepStrings(src) {
  let out = '';
  const n = src.length;
  for (let i = 0; i < n; ) {
    const c = src[i], d = src[i + 1];
    if (c === '/' && d === '/') { while (i < n && src[i] !== '\n') { out += ' '; i++; } }
    else if (c === '/' && d === '*') {
      const end = src.indexOf('*/', i + 2);
      const stop = end < 0 ? n : end + 2;
      for (; i < stop; i++) out += src[i] === '\n' ? '\n' : ' ';
    } else if (c === 'R' && d === '"' && /[^A-Za-z0-9_]/.test(src[i - 1] ?? ' ')) {
      const open = src.indexOf('(', i + 2);
      const delim = open < 0 ? '' : src.slice(i + 2, open);
      const end = open < 0 ? -1 : src.indexOf(')' + delim + '"', open);
      const stop = end < 0 ? n : end + delim.length + 2;
      const body = end < 0 ? '' : src.slice(open + 1, end);
      out += ' "' + body.replace(/["\\\n]/g, ' ') + '"' + (body.match(/\n/g) ?? []).join('');
      i = stop;
    } else if (c === '"') {
      out += c; i++;
      while (i < n && src[i] !== '"' && src[i] !== '\n') { if (src[i] === '\\') { out += src[i++]; } out += src[i++] ?? ''; }
      if (i < n && src[i] === '"') { out += '"'; i++; }
    } else if (c === "'" && !/[0-9a-fA-F]/.test(src[i - 1] ?? ' ')) {
      out += c; i++;
      while (i < n && src[i] !== "'" && src[i] !== '\n') { if (src[i] === '\\') { out += ' '; i++; } out += ' '; i++; }
      if (i < n && src[i] === "'") { out += "'"; i++; }
    } else { out += c; i++; }
  }
  return out;
}

const STRING_TOKEN = /^"/;
const PATTERN_TOKEN = /"(?:[^"\\\n]|\\.)*"|0[xX][0-9a-fA-F']+[uUlL]*|\d[\w.']*|[A-Za-z_]\w*|->|::|\.\.\.|\+\+|--|[^\s]/g;

export function tokenizeWithStrings(code) {
  const text = [];
  const line = [];
  let ln = 1, last = 0, m;
  PATTERN_TOKEN.lastIndex = 0;
  while ((m = PATTERN_TOKEN.exec(code))) {
    for (let k = last; k < m.index; k++) if (code.charCodeAt(k) === 10) ln++;
    last = m.index;
    text.push(m[0]);
    line.push(ln);
  }
  const close = matchClose(text);
  return { text, line, close };
}

// The string run starting at T[i] (adjacent literals join): its value and the index after it.
function stringRun(T, i) {
  let v = '', k = i;
  while (k < T.length && STRING_TOKEN.test(T[k])) { v += T[k].slice(1, -1); k++; }
  return k > i ? { value: v, end: k } : null;
}

// A declaration's initialiser: `open` is the `=` or `{` after the declared name (or after its
// `[]`). Its name, or null when this is not a declaration (`req.pattern = ".."`, `x = ".."`).
function declaredName(T, close, open) {
  let nameAt = open - 1;
  if (T[nameAt] === ']' && close[nameAt] > 0) nameAt = close[nameAt] - 1;
  const name = T[nameAt];
  if (!isName(name)) return null;
  const before = T[nameAt - 1];
  const typeLike = before === '*' || before === '&' || before === '>' || before === '&&' ||
    (isIdent(before) && !['return', 'else', 'case', 'throw', 'delete', 'new', 'goto', 'do', 'struct', 'class', 'enum', 'union', 'namespace'].includes(before));
  return typeLike ? name : null;
}

// Constants that hold a byte pattern: name -> patterns. Collected over every file of the plugin.
// Only a declaration counts (`const char* kX = ".."`, `char kX[] = ".."`, `kX[]{".."}`,
// `std::array<const char*, 2> kX = {..}`, `#define X ".."`), never an assignment to a member.
export function collectPatternConsts(tokens, consts) {
  const { text: T, close } = tokens;
  for (let i = 1; i < T.length; i++) {
    if (STRING_TOKEN.test(T[i]) && STRING_TOKEN.test(T[i - 1])) continue;
    const run = stringRun(T, i);
    if (!run || !isBytePattern(run.value)) continue;
    const p = i - 1;
    let name = null;
    if (T[p] === '=' || T[p] === '{') name = declaredName(T, close, p);
    else if (isIdent(T[p]) && T[p - 1] === 'define' && T[p - 2] === '#') name = T[p];
    if (name && isName(name)) consts.set(name, [run.value]);
  }
  for (let j = 1; j + 1 < T.length; j++) {
    let open = -1;
    if (T[j] === '=' && T[j + 1] === '{') open = j + 1;
    else if (T[j] === '{' && (T[j - 1] === ']' || isName(T[j - 1]))) open = j;
    const name = open < 0 || close[open] < 0 ? null : declaredName(T, close, j);
    if (!name) continue;
    const values = [];
    for (let k = open + 1; k < close[open]; k++) {
      const run = stringRun(T, k);
      if (!run) continue;
      if (isBytePattern(run.value)) values.push(run.value);
      k = run.end - 1;
    }
    if (values.length && isName(name)) consts.set(name, values);
  }
  return consts;
}

function functionBodies(T, close) {
  const bodies = [];
  for (let i = 0; i < T.length; i++) {
    if (T[i] !== '{' || close[i] < 0) continue;
    if (opensFunctionBody(T, close, i)) { bodies.push([i, close[i]]); i = close[i]; }
  }
  return bodies;
}

// The parameter names of the list `(` at `open`, by position (null for one without a name).
function paramNamesOf(T, close, open) {
  const end = close[open];
  const params = [];
  let cur = [];
  for (let k = open + 1; k < end; k++) {
    if ((T[k] === '(' || T[k] === '[' || T[k] === '{') && close[k] > k) { cur.push(T[k]); k = close[k] - 1; continue; }
    if (T[k] === ',') { params.push(cur); cur = []; } else cur.push(T[k]);
  }
  if (cur.length) params.push(cur);
  return params.map((p) => {
    const eq = p.indexOf('=');
    const head = eq < 0 ? p : p.slice(0, eq);
    return isName(head.at(-1)) ? head.at(-1) : null;
  });
}

// The function whose body opens at `s`: its name and parameter names, by position.
function functionHeader(T, close, s) {
  let j = s - 1;
  while (j > 0 && j > s - 12 && T[j] !== ')') j--;
  if (T[j] !== ')' || close[j] < 1) return null;
  return { name: T[close[j] - 1], names: paramNamesOf(T, close, close[j]) };
}

// Local and file-scope lambdas bound to a name: `auto find = [&](const char* p) { ... };`
function findLambdas(T, close) {
  const out = [];
  for (let i = 1; i + 1 < T.length; i++) {
    if (T[i] !== '=' || T[i + 1] !== '[' || !isName(T[i - 1]) || close[i + 1] < 0) continue;
    let j = close[i + 1] + 1;
    let names = [];
    if (T[j] === '(' && close[j] > 0) { names = paramNamesOf(T, close, j); j = close[j] + 1; }
    for (let g = 0; g < 12 && j < T.length && T[j] !== '{' && T[j] !== ';'; g++) j++;
    if (T[j] !== '{' || close[j] < 0) continue;
    out.push({ name: T[i - 1], at: i, names, body: [j, close[j]], wrapped: new Set() });
  }
  return out;
}

function splitArgs(T, close, open) {
  const args = [];
  let a = open + 1;
  for (let k = open + 1; k < close[open]; k++) {
    if ((T[k] === '(' || T[k] === '[' || T[k] === '{') && close[k] > k) { k = close[k]; continue; }
    if (T[k] === ',') { args.push([a, k]); a = k + 1; }
  }
  if (a < close[open]) args.push([a, close[open]]);
  return args;
}

// One argument or right-hand side [a, b): the patterns and parameter names it can be.
// `server ? kA : kB` gives both branches.
function classifyPatternArg(T, close, consts, a, b) {
  if (a >= b) return [];
  while (T[a] === '(' && close[a] === b - 1) { a++; b--; }
  for (let k = a; k < b; k++) {
    if ((T[k] === '(' || T[k] === '[' || T[k] === '{') && close[k] > k) { k = close[k]; continue; }
    if (T[k] !== '?') continue;
    let depth = 0, colon = -1;
    for (let m = k + 1; m < b; m++) {
      if ((T[m] === '(' || T[m] === '[' || T[m] === '{') && close[m] > m) { m = close[m]; continue; }
      if (T[m] === '?') depth++;
      else if (T[m] === ':') { if (depth === 0) { colon = m; break; } depth--; }
    }
    if (colon < 0) return [];
    return [...classifyPatternArg(T, close, consts, k + 1, colon), ...classifyPatternArg(T, close, consts, colon + 1, b)];
  }
  const run = stringRun(T, a);
  if (run && run.end === b) return isBytePattern(run.value) ? [{ pattern: run.value }] : [];
  let lo = a, hi = b;
  if (T[lo] === '&') lo++;
  if (T[hi - 1] === ')' && T[hi - 2] === '(' && (T[hi - 3] === 'c_str' || T[hi - 3] === 'data') && T[hi - 4] === '.') hi -= 4;
  if (T[hi - 1] === ']' && T[hi - 2] === '0' && T[hi - 3] === '[') hi -= 3;
  if (hi <= lo || !isName(T[hi - 1])) return [];
  for (let k = lo; k < hi - 1; k += 2) if (!isName(T[k]) || T[k + 1] !== '::') return [];
  if (T[hi - 2] !== undefined && hi - 1 > lo && T[hi - 2] !== '::') return [];
  const name = T[hi - 1];
  if (hi - 1 === lo) {
    const values = consts.get(name);
    return [{ name, values }];
  }
  const values = consts.get(name);
  return values ? [{ pattern: values[0] }] : [];
}

function previewPattern(p) {
  const parts = p.trim().split(/\s+/);
  return parts.slice(0, 6).join(' ') + (parts.length > 6 ? ' ...' : '');
}

const MAP_KEY_FLAG = 'PLUGIN_SCAN_FLAG_MAP_KEY';

// Findings for one file. `wrappers` maps a plugin function's name to the positions of its
// parameters that reach a scan helper; the registering calls (register = true) only fill it,
// and repeat until it stops growing, so a wrapper of a wrapper is found.
export function findPatternUses(tokens, file, consts, wrappers, register = false) {
  const { text: T, line: L, close } = tokens;
  const bodies = functionBodies(T, close);
  const lambdas = findLambdas(T, close);
  const findings = [];
  const bodyOf = (i) => bodies.find(([s, e]) => i > s && i < e) ?? null;
  const has = (s, e, name) => { for (let k = s; k <= e; k++) if (T[k] === name) return true; return false; };
  const stmtEnd = (k) => {
    while (k < T.length && T[k] !== ';') { k = (T[k] === '(' || T[k] === '[' || T[k] === '{') && close[k] > k ? close[k] + 1 : k + 1; }
    return Math.min(k, T.length - 1);
  };
  // Whether the request object named `x` (or the brace initialiser [s, e]) carries a map key:
  // a statement that names it and PLUGIN_SCAN_FLAG_MAP_KEY, or builds it with PluginMap::Request.
  // A PluginScanCandidate is a locator of some request, never a request of its own.
  const namedRequest = (x, range) => {
    const [s, e] = range ?? [0, T.length - 1];
    for (let k = Math.max(s - 40, 0); k <= e; k++) {
      if (T[k] !== x || T[k - 1] === '.' || T[k - 1] === '->' || T[k - 1] === '::') continue;
      for (let m = k - 1; m >= 0 && k - m < 15 && !['{', '}', ';', ',', '('].includes(T[m]); m--) if (T[m] === 'PluginScanCandidate') return 'candidate';
      if (k < s) continue;
      const end = stmtEnd(k);
      for (let m = k; m <= end; m++) {
        if (T[m] === MAP_KEY_FLAG) return 'keyed';
        if (T[m] === 'Request' && T[m + 1] === '(' && T[k + 1] === '=') return 'keyed';
      }
    }
    return 'bare';
  };
  const enclosingBrace = (i) => {
    for (let k = i - 1; k > 0; k--) {
      if ((T[k] === '}' || T[k] === ')' || T[k] === ']') && close[k] >= 0 && close[k] < k) { k = close[k]; continue; }
      if (T[k] === '{' && close[k] > i) return [k, close[k]];
      if (T[k] === ';') return null;
    }
    return null;
  };
  // Where a parameter named `name` lives at `at`: the innermost lambda with it, else the function.
  const ownerOf = (at, name) => {
    let lam = null;
    for (const l of lambdas) if (at > l.body[0] && at < l.body[1] && l.names.includes(name) && (!lam || l.body[0] > lam.body[0])) lam = l;
    if (lam) return { set: lam.wrapped, idx: lam.names.indexOf(name) };
    const body = bodyOf(at);
    const header = body ? functionHeader(T, close, body[0]) : null;
    if (header && isName(header.name) && header.names.includes(name)) {
      const set = wrappers.get(header.name) ?? new Set();
      wrappers.set(header.name, set);
      return { set, idx: header.names.indexOf(name) };
    }
    return null;
  };
  const sink = (at, a, b) => {
    const seen = new Set();
    for (const c of classifyPatternArg(T, close, consts, a, b)) {
      if (c.name !== undefined) {
        const owner = ownerOf(at, c.name);
        if (owner) { owner.set.add(owner.idx); continue; }
        if (!c.values) continue;
        c.pattern = c.values[0];
      }
      if (register || !c.pattern || seen.has(c.pattern)) continue;
      seen.add(c.pattern);
      findings.push({ file, line: L[at], kind: 'pattern', what: previewPattern(c.pattern) });
    }
  };
  for (let i = 1; i < T.length; i++) {
    const t = T[i];
    if (PATTERN_HELPERS.has(t) && T[i + 1] === '(' && close[i + 1] > 0 && T[close[i + 1] + 1] !== '{') {
      for (const [a, b] of splitArgs(T, close, i + 1)) sink(a, a, b);
    } else if (t === 'pattern' && (T[i - 1] === '.' || T[i - 1] === '->') && T[i + 1] === '=' && T[i + 2] !== '=') {
      let e = i + 2;
      while (e < T.length && T[e] !== ';' && T[e] !== ',' && T[e] !== '}') e = (T[e] === '(' || T[e] === '[' || T[e] === '{') && close[e] > e ? close[e] + 1 : e + 1;
      const recv = T[i - 2];
      let state;
      if (isName(recv)) state = namedRequest(recv, bodyOf(i));
      else if (recv === '{' || recv === ',') {
        const br = enclosingBrace(i);
        state = br && has(br[0], br[1], MAP_KEY_FLAG) ? 'keyed' : 'bare';
      } else {
        const [s, en] = bodyOf(i) ?? [0, T.length - 1];
        state = has(s, en, MAP_KEY_FLAG) ? 'keyed' : 'bare';
      }
      if (state === 'bare') sink(i, i + 2, e);
    } else if (t === 'PluginScanRequest' && T[i - 1] !== 'sizeof') {
      let j = i + 1;
      if (isName(T[j])) j++;
      if (T[j] === '=') j++;
      if (T[j] === '{' && close[j] > 0 && T[j + 1] !== '.' && !has(j, close[j], MAP_KEY_FLAG)) {
        const args = splitArgs(T, close, j);
        if (args[2]) sink(args[2][0], args[2][0], args[2][1]);
      }
    } else if (T[i + 1] === '(' && close[i + 1] > 0 && T[close[i + 1] + 1] !== '{' && T[i - 1] !== '.' && T[i - 1] !== '->' && T[i - 1] !== '::') {
      const sets = [];
      if (wrappers.has(t)) sets.push(wrappers.get(t));
      let lam = null;
      for (const l of lambdas) if (l.name === t && l.at < i) lam = l;
      if (lam && lam.wrapped.size) sets.push(lam.wrapped);
      if (!sets.length) continue;
      const args = splitArgs(T, close, i + 1);
      for (const set of sets) for (const idx of set) if (args[idx]) sink(args[idx][0], args[idx][0], args[idx][1]);
    }
  }
  return findings;
}

// ---- driver --------------------------------------------------------------

export function listSources(dirs) {
  const out = [];
  const walk = (d) => {
    for (const name of readdirSync(d)) {
      const p = join(d, name);
      const st = statSync(p);
      if (st.isDirectory()) { if (!SKIP_DIRS.has(name)) walk(p); }
      else if (SOURCE_EXT.test(name)) out.push(p);
    }
  };
  for (const d of dirs) walk(d);
  return out;
}

export function declaresMigrated(code) {
  return /\bPLUGIN_MAP_MIGRATED\b/.test(code);
}

// Applies the allow-list; returns { kept, allowed, stale }.
export function applyAllow(findings, allow, plugin) {
  const used = new Set();
  const kept = [];
  const allowed = [];
  for (const f of findings) {
    const idx = allow.exceptions.findIndex((e) =>
      (!e.plugin || e.plugin === plugin) &&
      (!e.file || f.file === e.file || f.file.endsWith('/' + e.file)) &&
      (!e.kind || e.kind === f.kind) &&
      (!e.what || f.what.includes(e.what)));
    if (idx >= 0) { used.add(idx); allowed.push({ ...f, reason: allow.exceptions[idx].reason }); } else kept.push(f);
  }
  const stale = allow.exceptions.filter((e, k) => e.plugin === plugin && !used.has(k));
  return { kept, allowed, stale };
}

// The directory file paths are reported (and matched against the allow-list)
// relative to: the git checkout holding the scanned source (a plain checkout or
// a worktree, both have a `.git` entry), so a finding reads the same wherever
// the checkout lives. Falls back to the scanned directory itself.
function pathRoot(file, sources) {
  const src = sources.find((s) => !relative(s, file).startsWith('..')) ?? dirname(file);
  for (let d = resolve(src); ; d = dirname(d)) {
    if (existsSync(join(d, '.git'))) return d;
    if (dirname(d) === d) return resolve(src);
  }
}

export function check({ plugin, sdkDir, sources, decls = [], allowFile, mode = 'auto', index = null, operationStats = null }) {
  const allow = loadAllow(allowFile);
  const idx = index ?? loadSdkIndex(sdkDir);
  const ctx = new Context({ index: idx, allow, plugin });
  const files = listSources(sources);
  // Declaration-only roots: parsed to register types, never reported and never part of the migrated check.
  const sameFile = (a, b) => process.platform === 'win32' ? resolve(a).toLowerCase() === resolve(b).toLowerCase() : resolve(a) === resolve(b);
  const declFiles = listSources(decls.filter((d) => existsSync(d))).filter((f) => !files.some((g) => sameFile(f, g)));
  const codes = [...files, ...declFiles].map((f, i) => {
    const blanked = blankDevRowFallback(readFileSync(f, 'utf8'), f);
    const code = stripNonCode(blanked);
    return { file: f, code, tokens: prepareFile(code, operationStats), ptokens: tokenizeWithStrings(stripCommentsKeepStrings(blanked)), declOnly: i >= files.length };
  });
  const rel = (f) => relative(pathRoot(f, sources), f).split(sep).join('/');
  const scan = (c, collect, registerTypes) => {
    if (operationStats) operationStats.scanFiles = (operationStats.scanFiles ?? 0) + 1;
    return scanFile(ctx, rel(c.file), c, collect, registerTypes);
  };
  const migrated = codes.some((c) => !c.declOnly && declaresMigrated(c.code));
  const forwardRefs = new Map();
  for (const c of codes) {
    const result = scan(c, true);
    forwardRefs.set(c.file, result.forwardTypeRefs);
  }
  const resolvesLater = (name) => {
    if (ctx.localTypesQualified.has(name) || ctx.localTypes.has(name) || ctx.aliases.has(name)) return true;
    const last = name.split('::').at(-1);
    return ctx.localTypes.has(last) || ctx.aliases.has(last);
  };
  // Only replay files that referenced an alias or source type before its declaration.
  for (const c of codes) {
    if (![...(forwardRefs.get(c.file) ?? [])].some(resolvesLater)) continue;
    scan(c, true, false);
  }
  // SR_SIZE_CHECK lists are plugin-wide; they are complete after the first pass.
  const all = [];
  let unresolved = 0;
  const paramsRows = new Map();
  for (const c of codes) collectParamsRows(c.tokens, paramsRows);
  const patternConsts = new Map(), patternWrappers = new Map();
  for (const c of codes) collectPatternConsts(c.ptokens, patternConsts);
  const wrapperCount = () => [...patternWrappers.values()].reduce((n, s) => n + s.size, 0);
  for (let round = 0, before = -1; round < 8 && before !== wrapperCount(); round++) {
    before = wrapperCount();
    for (const c of codes) findPatternUses(c.ptokens, '', patternConsts, patternWrappers, true);
  }
  const patterns = [];
  for (const c of codes) {
    if (c.declOnly) continue;
    const r = scan(c, false);
    all.push(...r.findings, ...findParamsCalls(c.tokens, rel(c.file), idx.paramsStructs, paramsRows));
    unresolved += r.unresolved;
    patterns.push(...findPatternUses(c.ptokens, rel(c.file), patternConsts, patternWrappers));
  }
  const covered = all.filter((f) => ['sizeof', 'stride', 'byvalue'].includes(f.kind) && ctx.sizeChecked.has(f.struct));
  const flagged = all.filter((f) => !covered.includes(f));
  const { kept, allowed, stale } = applyAllow(flagged, allow, plugin);
  const enforced = mode === 'enforce' || (mode === 'auto' && migrated);
  return { plugin, mode, migrated, enforced, findings: kept, patterns, allowed, sizeChecked: covered.length, stale, unresolved, files: files.length };
}

const MESSAGES = {
  member: (f) => `direct read of game member ${f.what}${f.owner && f.owner !== f.cls ? ` (declared on ${f.owner}, package ${f.pkg})` : ''}: request it by name from the loader (SR_FIELD or SR_BITFIELD) and read it through the field`,
  suspect: (f) => `member ${f.member} is declared only on game classes and its receiver could not be typed: read it through a loader field, or add an exception with a reason`,
  sizeof: (f) => `${f.what}: a compiled game layout; list SR_SIZE_CHECK(${f.struct}) or ask the loader`,
  stride: (f) => `${f.what}: a compiled stride of a game struct; list SR_SIZE_CHECK(${f.struct})`,
  byvalue: (f) => `${f.what}: a game struct held by value uses its compiled layout; list SR_SIZE_CHECK(${f.struct}) or hold a pointer`,
  overlay: (f) => `${f.what}: the plugin's own ${f.struct} laid over memory has a compiled layout; request the member by name from the loader instead`,
  offset: (f) => `compiled offset or address (${f.what}): resolve it by name through the loader`,
  pattern: (f) => `byte pattern "${f.what}" goes to a scan helper with no version map key: look the target up by name (PluginMap::Function, Site or a declared feature) and keep the pattern only as that lookup's fallback. Report only for now`,
  params: (f) => `${f.what} is passed to ProcessEvent with its compiled size and nothing checks the live ParmsSize: use SR_PARAMS_SIZE with PluginMap::ParamsBlockOf, or compare the live size with sizeof(SDK::Params::${f.struct}) first`,
};

export function formatFinding(f, severity, prefix = '') {
  return `${prefix}${f.file}(${f.line}): ${severity} RULE3 ${f.kind}: ${MESSAGES[f.kind](f)}`;
}

function parseArgs(argv) {
  const o = { source: [], decls: [], mode: 'auto' };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const v = () => { if (i + 1 >= argv.length) throw new Error(`${a} needs a value`); return argv[++i]; };
    if (a === '--plugin') o.plugin = v();
    else if (a === '--sdk') o.sdk = v();
    else if (a === '--source') o.source.push(v());
    else if (a === '--decls') o.decls.push(v());
    else if (a === '--allow') o.allow = v();
    else if (a === '--mode') o.mode = v();
    else if (a === '--json') o.json = v();
    else throw new Error(`unknown argument ${a}`);
  }
  if (!o.plugin || !o.sdk || !o.source.length) throw new Error('usage: rule3-check.mjs --plugin <name> --sdk <dir> --source <dir>... [--decls <dir>...] [--allow f] [--mode auto|enforce|report] [--json f]');
  if (!['auto', 'enforce', 'report'].includes(o.mode)) throw new Error(`--mode ${o.mode}: use auto, enforce or report`);
  o.allow ??= join(dirname(fileURLToPath(import.meta.url)), 'rule3-allow.json');
  for (const [k, p] of [['--sdk', o.sdk], ...o.source.map((s) => ['--source', s]), ...o.decls.map((d) => ['--decls', d]), ['--allow', o.allow]]) if (!existsSync(p)) throw new Error(`${k} ${p}: not found`);
  return o;
}

export function main(argv) {
  let o;
  try { o = parseArgs(argv); } catch (e) { process.stderr.write(`rule3-check: ${e.message}\n`); return EXIT_USAGE; }
  let r;
  try {
    r = check({ plugin: o.plugin, sdkDir: o.sdk, sources: o.source.map((s) => s.replace(/[\\/]+$/, '') || s), decls: o.decls.map((s) => s.replace(/[\\/]+$/, '') || s), allowFile: o.allow, mode: o.mode });
  } catch (e) { process.stderr.write(`rule3-check: ${e.message}\n`); return EXIT_USAGE; }
  const base = o.source.length === 1 ? o.source[0].replace(/[\\/]+$/, '') + sep : '';
  const sev = r.enforced ? 'error' : 'warning';
  for (const f of r.findings) process.stdout.write(formatFinding(f, sev, base) + '\n');
  for (const f of r.patterns) process.stdout.write(formatFinding(f, 'warning', base) + '\n');
  for (const e of r.stale) process.stdout.write(`rule3-check: warning: the exception for ${e.plugin} ${e.file ?? ''} ${e.what ?? ''} matched nothing; remove it\n`);
  const counts = {};
  for (const f of r.findings) counts[f.kind] = (counts[f.kind] ?? 0) + 1;
  process.stdout.write(`rule3-check: ${r.plugin}: ${r.findings.length} finding(s) ${JSON.stringify(counts)}, ${r.allowed.length} allowed, ${r.sizeChecked} size-checked, ${r.unresolved} untyped receiver(s); ${r.files} files; ${r.patterns.length} pattern(s) (report only); ` +
    `${r.enforced ? 'ENFORCED' : `report only (${r.mode === 'auto' ? 'the plugin does not set PLUGIN_MAP_MIGRATED' : 'report mode'})`}\n`);
  if (o.json) writeFileSync(o.json, JSON.stringify({ ...r, counts, patternCount: r.patterns.length, status: r.findings.length === 0 ? 'clean' : r.enforced ? 'fail' : 'findings' }, null, 2) + '\n');
  return r.enforced && r.findings.length ? EXIT_VIOLATION : EXIT_OK;
}

if (process.argv[1] && basename(process.argv[1]) === 'rule3-check.mjs') process.exitCode = main(process.argv.slice(2));
