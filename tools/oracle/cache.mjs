// SPDX-License-Identifier: LGPL-3.0-only
//
// Run the cache tests of http-tests/cache-tests against the address given, as tests of a
// private cache, and compare what fails with the list of what is known to (cache.sh).
//
// Usage: node cache.mjs <directory of the tests> <base address> <known differences>

import fs from 'node:fs'
import path from 'node:path'
import { pathToFileURL } from 'node:url'

const [dir, base, known] = process.argv.slice(2)
const load = async name => import(pathToFileURL(path.join(dir, name)))
const tests = (await load('tests/index.mjs')).default
const { runTests, getResults } = await load('test-engine/client/runner.mjs')

await runTests(tests, true, base)
const results = getResults()

const listed = new Map()
for (const line of fs.readFileSync(known, 'utf8').split('\n')) {
  if (line !== '' && !line.startsWith('#')) {
    const [id, why] = line.split('\t')
    listed.set(id, why)
  }
}

// A test says how much it counts: what is `required` of a cache, what is `optimal`, and
// what a `check` only looks at.
let ran = 0
let passed = 0
let failed = 0
let stale = 0
let without = 0
const optional = []
for (const suite of tests) {
  for (const test of suite.tests) {
    const result = results[test.id]
    if (result === undefined) continue
    ran++
    // As the tests have it: what stands on a test that failed says nothing.
    if (result !== true && (test.depends_on || []).some(id => results[id] !== true)) {
      without++
      continue
    }
    const kind = test.kind || 'required'
    const good = result === true
    if (good) {
      passed++
      if (listed.has(test.id)) {
        stale++
        console.log(`listed, but passes: ${test.id}`)
      }
    } else if (kind === 'required' && !listed.has(test.id)) {
      failed++
      console.log(`FAILED ${test.id}: ${test.name}: ${JSON.stringify(result)}`)
    } else if (kind !== 'required') {
      optional.push(`${kind} ${test.id}: ${JSON.stringify(result)}`)
    }
  }
}
if (process.env.GHCLI_CACHE_ALL) console.log(optional.join('\n'))
console.log(`cache tests: ${ran} ran, ${passed} passed, ${optional.length} optional not, ` +
  `${without} stand on one of those, ` +
  `${listed.size} listed, ${failed} failed, ${stale} listed that pass`)
process.exit(ran === 0 || failed > 0 || stale > 0 ? 1 : 0)
