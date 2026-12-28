// Fetches every approved list and records what it looks like today: its hash, size and
// domain count. It runs without secrets, because it reads bytes that Lava does not control.
// The result is advisory. Membership, names and addresses come only from catalog/.
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {appendFileSync, mkdirSync, writeFileSync} from 'node:fs';
import {dirname} from 'node:path';
import {pathToFileURL} from 'node:url';
import {isDeepStrictEqual} from 'node:util';
import {loadCanonical} from './inventory-source.mjs';
import {validateCanonical} from './build-catalog.mjs';

export const LIVE_CATALOG = 'https://api.lavasecurity.app/v1/catalog';
const MAX_LIST_BYTES = 25 * 1024 * 1024, MAX_CATALOG_BYTES = 8 * 1024 * 1024;
const MAX_LINE = 2048, MAX_DOMAINS = 2_000_000, PARALLEL = 6, ATTEMPTS = 3;
const FIELDS = ['version_id', 'entry_count', 'byte_size', 'source_hash', 'normalized_hash', 'accepted_source_hashes', 'published_at'];
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const isIP = value => /^(\d{1,3}\.){3}\d{1,3}$/.test(value) || value.includes(':');

function isDomain(domain) {
  if (domain.length < 1 || domain.length > 253 || isIP(domain)) return false;
  const labels = domain.split('.');
  return labels.length >= 2 && labels.every(label => label.length <= 63 && /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(label));
}
function dnsmasqDomain(raw) {
  const match = /^(?:address|server|local)=\/([^/]+)\//.exec(raw.trim().toLowerCase());
  return match ? match[1].replace(/\.$/, '') : null;
}
function listDomain(raw) {
  let line = raw.trim().toLowerCase();
  if (!line || /^(#|!|\/\/|\[|@@)/.test(line)) return null;
  const comment = line.indexOf('#');
  if (comment >= 0) line = line.slice(0, comment).trim();
  const columns = line.split(/\s+/);
  if (columns.length >= 2 && isIP(columns[0])) line = columns[1];
  if (line.startsWith('||')) {
    line = line.slice(2);
    const end = line.search(/[\^/$]/);
    if (end >= 0) line = line.slice(0, end);
  }
  line = line.replace(/^\*?\./, '').replace(/\.$/, '');
  return !line || /[/$*:]/.test(line) ? null : line;
}
// Same rules as the Worker's normalizeBlocklist, so counts and hashes stay comparable.
export function normalizeList(text, format) {
  const domains = new Set();
  for (const line of text.split(/\r?\n/)) {
    if (line.length > MAX_LINE) throw new Error('has an overlong line');
    const domain = format === 'dnsmasq' ? dnsmasqDomain(line) : listDomain(line);
    if (!domain || !isDomain(domain)) continue;
    domains.add(domain);
    if (domains.size > MAX_DOMAINS) throw new Error('has too many domains');
  }
  if (domains.size === 0) throw new Error('has no usable domains');
  return [...domains].sort();
}

async function download(url, maximum, {fetchImpl, wait}) {
  for (let attempt = 1; ; attempt++) {
    let refused = false;
    try {
      const response = await fetchImpl(url, {signal: AbortSignal.timeout(60000),
        headers: {'User-Agent': 'LavaSecCatalogSync/0.2 (+https://github.com/lavasecurity/lavasec-filters)'}});
      if (!response.ok || !response.body) {
        refused = response.status >= 400 && response.status < 500 && response.status !== 429;
        throw new Error(`answered HTTP ${response.status}`);
      }
      const chunks = []; let size = 0;
      for await (const chunk of response.body) {
        size += chunk.length;
        if (size > maximum) { refused = true; throw new Error('is too large'); }
        chunks.push(chunk);
      }
      return Buffer.concat(chunks);
    } catch (error) {
      if (refused || attempt >= ATTEMPTS) throw error;
      await wait(attempt * 2000);
    }
  }
}

const hasAcceptedCopy = entry => Array.isArray(entry?.accepted_source_hashes) &&
  entry.accepted_source_hashes.some(hash => /^[a-f0-9]{64}$/.test(hash?.sha256) && hash.status === 'accepted');
const pick = entry => Object.fromEntries(FIELDS.map(field => [field, entry[field]]));

async function observeList(definition, live, options) {
  const identity = {id: definition.id, source_url: definition.source_url, parse_format: definition.parse_format};
  // A published copy counts only for the same address and parser.
  const previous = live?.source_url === definition.source_url && live?.parse_format === definition.parse_format &&
    hasAcceptedCopy(live) ? live : null;
  try {
    const bytes = await download(definition.source_url, MAX_LIST_BYTES, options);
    const domains = normalizeList(new TextDecoder('utf-8', {fatal: true}).decode(bytes), definition.parse_format);
    const source_hash = sha256(bytes), normalized_hash = sha256(domains.join('\n') + '\n');
    const facts = {entry_count: domains.length, byte_size: bytes.length, source_hash, normalized_hash};
    if (previous && Object.keys(facts).every(key => previous[key] === facts[key])) {
      return {status: 'unchanged', observation: {...identity, ...pick(previous)}};
    }
    const published_at = options.now.toISOString();
    const stamp = published_at.replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z');
    return {status: 'updated', observation: {...identity, ...facts, published_at,
      version_id: `${definition.id}-${stamp}-${source_hash.slice(0, 12)}`,
      accepted_source_hashes: [{sha256: source_hash, byte_size: bytes.length, entry_count: domains.length,
        reviewed_at: published_at, status: 'accepted'}]}};
  } catch (error) {
    const reason = String(error?.message ?? error).replace(/[^\x20-\x7e]/g, '').slice(0, 200);
    return previous ? {status: 'kept', reason, observation: {...identity, ...pick(previous)}} : {status: 'missing', reason};
  }
}

export async function observeAll(approved, liveCatalog, {fetchImpl = fetch, now = new Date(),
  wait = ms => new Promise(resolve => setTimeout(resolve, ms))} = {}) {
  const definitions = [...approved.sources, ...approved.guardrails];
  const live = new Map([...(liveCatalog?.sources ?? []), ...(liveCatalog?.guardrails ?? [])].map(entry => [entry.id, entry]));
  const results = new Array(definitions.length); let next = 0;
  await Promise.all(Array.from({length: PARALLEL}, async () => {
    while (next < definitions.length) {
      const index = next++;
      results[index] = await observeList(definitions[index], live.get(definitions[index].id), {fetchImpl, now, wait});
    }
  }));
  const report = results.map(({status, reason}, index) => ({id: definitions[index].id, status, ...(reason ? {reason} : {})}));
  const guardrails = new Set(approved.guardrails.map(entry => entry.id));
  const observations = results.map(result => result.observation).filter(Boolean);
  return {format: 1, observed_at: now.toISOString(), report,
    sources: observations.filter(entry => !guardrails.has(entry.id)),
    guardrails: observations.filter(entry => guardrails.has(entry.id))};
}

// iPhones cannot rebuild a filter while a list they use has no accepted copy, so a catalog
// with such a list must not be published. Many failures at once mean that this run is broken.
export function blockingProblem(report) {
  const missing = report.filter(entry => entry.status === 'missing').map(entry => entry.id);
  if (missing.length) return `No accepted copy exists for: ${missing.join(', ')}`;
  const failed = report.filter(entry => entry.status === 'kept').length;
  return failed * 3 > report.length ? `${failed} of ${report.length} lists could not be read` : null;
}

export function changedLists(before, after) {
  const old = new Map([...before.sources, ...before.guardrails].map(entry => [entry.id, entry]));
  const changed = entry => !isDeepStrictEqual(
    [entry.source_url, entry.parse_format], [old.get(entry.id)?.source_url, old.get(entry.id)?.parse_format]);
  return {sources: after.sources.filter(changed), guardrails: after.guardrails.filter(changed)};
}

async function main() {
  const canonical = loadCanonical(), checkOnly = process.argv[2] === '--changed';
  let approved = validateCanonical(canonical), live = null;
  if (checkOnly) {
    if (!/^[a-f0-9]{40}$/.test(process.env.BASE_SHA ?? '')) throw new Error('Expected immutable base SHA');
    const base = JSON.parse(execFileSync('git', ['show', `${process.env.BASE_SHA}:dist/inventory.json`], {encoding: 'utf8'}));
    approved = changedLists(base, approved);
  } else {
    live = JSON.parse(await download(LIVE_CATALOG, MAX_CATALOG_BYTES,
      {fetchImpl: fetch, wait: ms => new Promise(resolve => setTimeout(resolve, ms))}));
  }
  const result = await observeAll(approved, live);
  const lines = result.report.filter(entry => entry.status !== 'unchanged')
    .map(entry => `- \`${entry.id}\`: ${entry.status}${entry.reason ? ` (${entry.reason})` : ''}`);
  const summary = `Read ${result.report.length} lists; ${result.report.length - lines.length} unchanged.\n${lines.join('\n')}\n`;
  process.stdout.write(summary);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary);
  if (!checkOnly) {
    const path = process.argv[2] ?? 'out/observations.json';
    mkdirSync(dirname(path), {recursive: true});
    writeFileSync(path, JSON.stringify(result, null, 2) + '\n');
  }
  const problem = blockingProblem(result.report);
  if (problem) { process.stderr.write(problem + '\n'); process.exitCode = 1; }
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
