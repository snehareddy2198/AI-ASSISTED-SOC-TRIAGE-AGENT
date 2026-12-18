import { analyzeAlert, getAiStatus } from '../server/ai.mjs'
import { readFile } from 'node:fs/promises'
import { normalizeRecord } from '../server/domain.mjs'

const cases = process.argv[2] ? JSON.parse(await readFile(process.argv[2], 'utf8')) : [
  { expected: 'benign', alert: { title: 'Approved maintenance', severity: 'Low', description: 'Change ticket verified by analyst. Approved update completed on schedule.', source: 'Test', entities: ['host:test1'] } },
  { expected: 'malicious', alert: { title: 'Confirmed malware', severity: 'Critical', description: 'Analyst confirmed a malicious file executed. Endpoint isolated by response team.', source: 'Test', entities: ['host:test2'] } },
]
if (!Array.isArray(cases) || !cases.length) throw new Error('Supply a nonempty labeled array')
const status = await getAiStatus()
if (!status.available) throw new Error(status.reason ?? 'AI unavailable')
const counts = { matches: 0, falseAlarms: 0, misses: 0, underclassified: 0, uncertain: 0, errors: 0 }
for (const { expected, alert } of cases) {
  if (!['benign','malicious'].includes(expected)) throw new Error('Expected a binary reference label')
  const normalized = normalizeRecord(alert)
  try {
    const { verdict, confidence } = await analyzeAlert(normalized)
    console.log({ expected, verdict, confidence })
    if (verdict === expected) counts.matches++
    if (verdict === 'uncertain') counts.uncertain++
    else if (expected === 'malicious' && verdict === 'benign') counts.misses++
    else if (expected === 'malicious' && verdict === 'suspicious') counts.underclassified++
    else if (expected === 'benign' && verdict !== 'benign') counts.falseAlarms++
  } catch (error) {
    console.error(error.issues?.map(issue => [issue.path, issue.code]) ?? error.name)
    counts.errors++
  }
}
console.log({ model: status.model, samples: cases.length, ...counts })
if (counts.errors) process.exitCode = 1
