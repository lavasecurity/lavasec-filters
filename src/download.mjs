// The signed catalog is published on this repository's `published` branch. The branch
// needs no protection of its own: every reader verifies the signature.
export const PUBLISHED_CATALOG = 'https://raw.githubusercontent.com/lavasecurity/lavasec-filters/published/catalog.json';
const ATTEMPTS = 3;
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

export async function download(url, maximum, {fetchImpl = fetch, wait = sleep, redirect = 'follow'} = {}) {
  for (let attempt = 1; ; attempt++) {
    let refused = false;
    try {
      const response = await fetchImpl(url, {redirect, signal: AbortSignal.timeout(60000),
        headers: {'User-Agent': 'LavaSecCatalogSync/0.2 (+https://github.com/lavasecurity/lavasec-filters)'}});
      if (!response.ok || !response.body) {
        refused = response.status >= 400 && response.status < 500 && response.status !== 429;
        throw Object.assign(new Error(`answered HTTP ${response.status}`), {status: response.status});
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
