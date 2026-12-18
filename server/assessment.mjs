// These indicators only raise review priority. Alert text is an untrusted claim.
const evidence = [
  ['unauthorized access', /\b(?:unauthori[sz]ed (?:access|session|login|sign-in)|account (?:was )?taken over|account takeover|compromised account)\b/i],
  ['data or credential theft', /\b(?:stolen (?:files?|data|keys?|credentials?|tokens?)|(?:stole|exfiltrated) (?:\w+ ){0,3}(?:credentials|data|records|documents|files)|(?:messages|credentials|files|data) (?:were |was )?stolen|data exfiltration)\b/i],
  ['malicious execution or infection', /\b(?:executed malicious code|malware (?:execution|infection)|ransomware encrypted|infected (?:device|host|endpoint)|malicious (?:file|code) (?:was )?executed)\b/i],
]
const corroboration = /\b(?:confirm(?:s|ed)?|verif(?:y|ies|ied)|established|proven|validated)\b/i
const ambiguous = /\b(?:no|not|never|without|none|unconfirmed|unverified|denied|ruled out|prevented|blocked|attempt(?:ed)?|possible|suspected|potential|might|may|could|if|simulation|simulated|exercise|test|training|drill|example|false positive|ignore|hypothetical|would|reportedly)\b|n't\b|[?"`]/i

export function assessEvidence(alert, model) {
  const description = alert.description ?? ''
  const raw = model?.verdict ?? null
  if (!ambiguous.test(description)) {
    for (const sentence of description.split(/[.!;\n]/)) {
      if (!corroboration.test(sentence)) continue
      const match = evidence.find(([, pattern]) => pattern.test(sentence))
      if (match) return {
        verdict: 'malicious',
        reason: 'The alert reports confirmation of ' + match[0] + '. Verify this claim against the original records.',
      }
    }
  }
  if (raw === 'benign' && ['High', 'Critical'].includes(alert.severity) &&
      /\b(?:disavows|denies|unrecognized|unexpected|unexplained)\b/i.test(description)) {
    return { verdict: 'suspicious', reason: 'A high-priority alert reports disputed or unexplained activity. Check with the owner.' }
  }
  return { verdict: raw, reason: null }
}
