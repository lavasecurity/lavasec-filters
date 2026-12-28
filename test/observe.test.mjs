import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {buildCatalog} from '../src/build-catalog.mjs';
import {loadCanonical} from '../src/inventory-source.mjs';
import {blockingProblem, changedLists, lastCatalog, normalizeList, observeAll} from '../src/observe.mjs';

const sha256 = text => createHash('sha256').update(text).digest('hex');
const now = new Date('2026-12-28T06:17:00.000Z');
const list = (id, more = {}) => ({id, source_url: `https://provider.example/${id}.txt`, parse_format: 'auto', ...more});
const approvedOf = (...sources) => ({sources, guardrails: []});
function provider(answers) {
  const calls = [];
  return {calls, now, wait: async () => {}, fetchImpl: async url => {
    calls.push(url);
    const answer = answers[url.split('/').pop().replace('.txt', '')];
    const next = Array.isArray(answer) ? answer.shift() : answer;
    if (next instanceof Error) throw next;
    return typeof next === 'number' ? new Response('no', {status: next}) : new Response(next);
  }};
}
async function published(definition, text) {
  const {sources: [entry]} = await observeAll(approvedOf(definition), null,
    {...provider({[definition.id]: text}), now: new Date('2026-12-01T00:00:00.000Z')});
  return entry;
}

test('a readable list gets a fresh fingerprint and an accepted copy', async () => {
  const text = '# header\n0.0.0.0 ads.example.com\nads.example.com\ntracker.example.net\n';
  const result = await observeAll(approvedOf(list('a')), null, provider({a: text}));
  assert.deepEqual(result.report, [{id: 'a', status: 'updated'}]);
  assert.deepEqual(result.sources, [{...list('a'), entry_count: 2, byte_size: text.length, source_hash: sha256(text),
    normalized_hash: sha256('ads.example.com\ntracker.example.net\n'), published_at: now.toISOString(),
    version_id: `a-20261228T061700Z-${sha256(text).slice(0, 12)}`,
    accepted_source_hashes: [{sha256: sha256(text), byte_size: text.length, entry_count: 2,
      reviewed_at: now.toISOString(), status: 'accepted'}]}]);
});

test('an unchanged list keeps its published identity', async () => {
  const live = await published(list('a'), 'ads.example.com\n');
  const result = await observeAll(approvedOf(list('a')), {sources: [live]}, provider({a: 'ads.example.com\n'}));
  assert.equal(result.report[0].status, 'unchanged');
  assert.deepEqual(result.sources, [live]);
});

test('an unreadable list keeps its last published copy and says why', async () => {
  const live = await published(list('a'), 'ads.example.com\n');
  for (const [answer, reason] of [[404, /HTTP 404/], ['<html>moved</html>', /no usable domains/], [new Error('reset'), /reset/]]) {
    const result = await observeAll(approvedOf(list('a')), {sources: [live]}, provider({a: answer}));
    assert.equal(result.report[0].status, 'kept');
    assert.match(result.report[0].reason, reason);
    assert.deepEqual(result.sources, [live]);
  }
});

test('a copy from another address or parser is never carried over', async () => {
  const live = await published(list('a'), 'ads.example.com\n');
  for (const change of [{source_url: 'https://provider.example/moved/a.txt'}, {parse_format: 'dnsmasq'}]) {
    const result = await observeAll(approvedOf(list('a', change)), {sources: [live]}, provider({a: 404}));
    assert.deepEqual([result.report[0].status, result.sources], ['missing', []]);
    assert.match(blockingProblem(result.report), /No accepted copy exists for: a/);
  }
});

test('temporary failures are retried and permanent ones are not', async () => {
  const flaky = provider({a: [503, new Error('reset'), 'ads.example.com\n']});
  assert.equal((await observeAll(approvedOf(list('a')), null, flaky)).report[0].status, 'updated');
  assert.equal(flaky.calls.length, 3);
  const gone = provider({a: 404});
  await observeAll(approvedOf(list('a')), null, gone);
  assert.equal(gone.calls.length, 1);
});

test('a few unreadable lists do not stop the catalog, but many do', () => {
  const report = kept => Array.from({length: 33}, (_, index) => ({id: `l${index}`, status: index < kept ? 'kept' : 'updated'}));
  assert.equal(blockingProblem(report(0)), null);
  assert.equal(blockingProblem(report(11)), null);
  assert.match(blockingProblem(report(12)), /12 of 33/);
});

test('every supported list syntax yields the same domains as the Worker did', () => {
  const text = ['! note', '[Adblock]', '@@||allowed.example^', '||ads.example^$third-party', '*.wild.example', '.dot.example',
    '127.0.0.1 Host.Example # inline', 'plain.example.', 'bad_label.example', 'path.example/x', 'localhost', '::1 v6.example'].join('\r\n');
  assert.deepEqual(normalizeList(text, 'auto'),
    ['ads.example', 'dot.example', 'host.example', 'plain.example', 'v6.example', 'wild.example']);
  assert.deepEqual(normalizeList('server=/dns.example/\naddress=/b.example/0.0.0.0\nplain.example', 'dnsmasq'), ['b.example', 'dns.example']);
  assert.throws(() => normalizeList('a'.repeat(2049), 'auto'), /overlong/);
});

test('observations flow into the signed candidate for every approved list', async () => {
  const canonical = loadCanonical();
  const result = await observeAll(canonical, null, {now, wait: async () => {}, fetchImpl: async () => new Response('server=/a.example/\nb.example\n')});
  assert.equal(blockingProblem(result.report), null);
  const catalog = buildCatalog(canonical, result, now);
  assert.equal(catalog.sources.length, canonical.sources.length);
  assert(catalog.sources.every(source => source.entry_count === 1 && source.accepted_source_hashes.length === 1));
});

test('a pull request checks only lists whose address or parser changed', () => {
  const before = approvedOf(list('a'), list('b'), list('c', {name: 'Old'}));
  const after = approvedOf(list('a'), list('b', {parse_format: 'hosts'}), list('c', {name: 'New'}), list('d'));
  assert.deepEqual(changedLists(before, after).sources.map(entry => entry.id), ['b', 'd']);
});

test('the last good copies come from the published file, or from the API before one exists', async () => {
  const from = answers => ({wait: async () => {}, fetchImpl: async url => {
    const answer = answers[new URL(url).hostname];
    return typeof answer === 'number' ? new Response('no', {status: answer}) : new Response(JSON.stringify(answer));
  }});
  const github = 'raw.githubusercontent.com', api = 'api.lavasecurity.app';
  assert.deepEqual(await lastCatalog(from({[github]: {id: 'published'}, [api]: 500})), {id: 'published'});
  assert.deepEqual(await lastCatalog(from({[github]: 404, [api]: {id: 'served'}})), {id: 'served'});
  await assert.rejects(lastCatalog(from({[github]: 503, [api]: {id: 'served'}})), /503/);
});
