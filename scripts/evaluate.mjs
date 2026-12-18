import { analyzeAlert, getAiStatus } from '../server/ai.mjs'
import { readFile } from 'node:fs/promises'
import { normalizeRecord } from '../server/domain.mjs'
import { evaluateCases } from './metrics.mjs'

const files = process.argv.slice(2)
const status = await getAiStatus()
if (!status.available) throw new Error(status.reason ?? 'AI unavailable')
const totals = []
for (const file of files.length ? files : ['samples/evaluation.json']) {
  const cases = JSON.parse((await readFile(file, 'utf8')).replace(/^\uFEFF/, ''))
  if (!Array.isArray(cases) || !cases.length) throw new Error('Supply a nonempty labeled array')
  const inputs = cases.map(({ expected, alert }) => {
    if (!['benign','malicious'].includes(expected)) throw new Error('Expected a binary reference label')
    return { expected, alert: normalizeRecord(alert) }
  })
  const results = []
  for (const { expected, alert } of inputs) {
    let result = null
    try {
      result = await analyzeAlert(alert)
    } catch (error) {
      console.error(error.issues?.map(issue => [issue.path, issue.code]) ?? error.name)
      process.exitCode = 1
    }
    const row = { alert, expected, result }
    results.push(row)
    totals.push(row)
    console.log(file, results.length, expected, result?.verdict ?? 'error')
  }
  console.log(status.model, file)
  console.table(evaluateCases(results))
}
if (files.length > 1) console.table(evaluateCases(totals))
