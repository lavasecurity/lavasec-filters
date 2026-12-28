import {readFileSync, writeFileSync, mkdirSync, existsSync, statSync} from 'node:fs';
import {loadCanonical} from './inventory-source.mjs';
import {buildCatalog} from './build-catalog.mjs';
import {signCatalog, MAX_BYTES} from './authorization.mjs';
import {download, PUBLISHED_CATALOG} from './download.mjs';
try {
  const approved=loadCanonical();
  const pins=JSON.parse(readFileSync('policy/public-keys.json'));
  const retiredKeys=existsSync('policy/retired-keys.json')?JSON.parse(readFileSync('policy/retired-keys.json')):{};
  // Written by observe.mjs in a separate job that holds no secrets.
  const observed=process.env.CATALOG_OBSERVATIONS_PATH;
  if(statSync(observed).size>MAX_BYTES) throw new Error('Observations exceed byte limit');
  const observations=JSON.parse(readFileSync(observed));
  const candidate=buildCatalog(approved,observations);
  // Bootstrap is an explicit commissioning choice, never an automatic reaction to a failed read.
  const previous=process.env.CATALOG_BOOTSTRAP==='true'?undefined:
    JSON.parse(await download(PUBLISHED_CATALOG,MAX_BYTES,{redirect:'error'})).catalog_authorization;
  if (process.env.CATALOG_BOOTSTRAP!=='true' && !previous) throw new Error('Previous authorization missing');
  const result=signCatalog(candidate,approved,process.env.CATALOG_SIGNING_PRIVATE_KEY,
    process.env.CATALOG_SIGNING_KEY_ID,{pins,previous,retiredKeys});
  mkdirSync('out',{recursive:true});
  writeFileSync('out/catalog.json',JSON.stringify(result,null,2)+'\n',{mode:0o600});
} catch {
  // Private key parse errors can contain secret input. Never echo error objects in this job.
  process.stderr.write('Signing failed; check inventory, pins, endpoint access and validity. No artifact published.\n');
  process.exitCode=1;
}
