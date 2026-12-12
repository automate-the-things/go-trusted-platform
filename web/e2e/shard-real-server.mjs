#!/usr/bin/env node
// shard-real-server.mjs <shard> <count>: the real-server spec files shard
// <shard> (1-based) of <count> runs, one path per line, relative to web/.
//
// The shards are balanced by measured time, not by file count: every spec
// file in e2e/real-server/ is weighted by its seconds in
// e2e/real-server-timings.json and placed, heaviest first, on the shard with
// the least time so far (ties to the lower shard). A file the timings lack
// weighs the median of the known files, so a new spec always runs on some
// shard. Every file lands on exactly one shard, and the output is the same
// for the same tree, so the shards of one run cover the suite exactly once.
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const specDir = join(here, 'real-server');

const [shardArg, countArg] = process.argv.slice(2);
const shard = Number(shardArg);
const count = Number(countArg);
if (!Number.isInteger(count) || count < 1 || !Number.isInteger(shard) || shard < 1 || shard > count) {
  console.error('usage: shard-real-server.mjs <shard> <count>, 1 <= shard <= count');
  process.exit(2);
}

const seconds = JSON.parse(readFileSync(join(here, 'real-server-timings.json'), 'utf8')).seconds;
const files = readdirSync(specDir).filter((f) => f.endsWith('.spec.ts')).sort();
if (files.length === 0) {
  console.error(`shard-real-server: no spec files in ${specDir}`);
  process.exit(1);
}

const known = Object.values(seconds).sort((a, b) => a - b);
const median = known.length ? known[Math.floor(known.length / 2)] : 1;
const weighted = files
  .map((f) => ({ f, w: typeof seconds[f] === 'number' ? seconds[f] : median }))
  .sort((a, b) => b.w - a.w || a.f.localeCompare(b.f));

const load = Array(count).fill(0);
const assigned = Array.from({ length: count }, () => []);
for (const { f, w } of weighted) {
  let best = 0;
  for (let i = 1; i < count; i++) {
    if (load[i] < load[best]) best = i;
  }
  load[best] += w;
  assigned[best].push(f);
}

const mine = assigned[shard - 1].sort();
if (mine.length === 0) {
  console.error(`shard-real-server: shard ${shard} of ${count} has no spec file`);
  process.exit(1);
}
console.error(`shard-real-server: shard ${shard}/${count}: ${mine.length} of ${files.length} files, ${load[shard - 1].toFixed(0)} s of ${load.reduce((a, b) => a + b, 0).toFixed(0)} s measured`);
for (const f of mine) {
  console.log(`e2e/real-server/${f}`);
}
