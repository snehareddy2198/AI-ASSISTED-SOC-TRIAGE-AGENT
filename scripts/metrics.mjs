import { assessEvidence } from '../server/assessment.mjs'

export function evaluateCases(rows) {
  function score(hybrid) {
    const counts = { samples: rows.length, exact: 0, falseAlarms: 0, misses: 0, underclassified: 0, uncertain: 0, errors: 0 }
    for (const { alert, expected, result } of rows) {
      // Keep a failed model call visible in both columns, even if a rule can still warn.
      if (!result) { counts.errors++; continue }
      const verdict = hybrid ? assessEvidence(alert, result).verdict : result.verdict
      if (verdict === expected) counts.exact++
      else if (verdict === 'uncertain') counts.uncertain++
      else if (expected === 'benign') counts.falseAlarms++
      else if (verdict === 'benign') counts.misses++
      else counts.underclassified++
    }
    return { ...counts, exactPercent: Number((100 * counts.exact / rows.length).toFixed(2)) }
  }
  return { model: score(false), hybrid: score(true) }
}
