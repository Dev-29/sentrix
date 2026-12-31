// The stages of an attack, as MITRE ATT&CK names them. Rules carry them as tags.
export const stages: Record<string, string> = {
  reconnaissance: 'Reconnaissance',
  resource_development: 'Resource development',
  initial_access: 'Initial access',
  execution: 'Execution',
  persistence: 'Persistence',
  privilege_escalation: 'Privilege escalation',
  defense_evasion: 'Defense evasion',
  credential_access: 'Credential access',
  discovery: 'Discovery',
  lateral_movement: 'Lateral movement',
  collection: 'Collection',
  command_and_control: 'Command and control',
  exfiltration: 'Exfiltration',
  impact: 'Impact',
}

// The names of the techniques in the rules that come with Sentrix.
const techniques: Record<string, string> = {
  T1003: 'OS credential dumping',
  T1021: 'Remote services',
  T1027: 'Obfuscated files or information',
  T1033: 'System owner/user discovery',
  T1036: 'Masquerading',
  T1046: 'Network service discovery',
  T1047: 'Windows Management Instrumentation',
  T1053: 'Scheduled task/job',
  T1055: 'Process injection',
  T1059: 'Command and scripting interpreter',
  T1069: 'Permission groups discovery',
  T1070: 'Indicator removal',
  T1078: 'Valid accounts',
  T1082: 'System information discovery',
  T1083: 'File and directory discovery',
  T1087: 'Account discovery',
  T1090: 'Proxy',
  T1098: 'Account manipulation',
  T1105: 'Ingress tool transfer',
  T1110: 'Brute force',
  T1112: 'Modify registry',
  T1136: 'Create account',
  T1190: 'Exploit public-facing application',
  T1204: 'User execution',
  T1218: 'System binary proxy execution',
  T1482: 'Domain trust discovery',
  T1490: 'Inhibit system recovery',
  T1505: 'Server software component',
  T1543: 'Create or modify system process',
  T1546: 'Event triggered execution',
  T1547: 'Boot or logon autostart execution',
  T1548: 'Abuse elevation control mechanism',
  T1550: 'Use alternate authentication material',
  T1552: 'Unsecured credentials',
  T1558: 'Steal or forge Kerberos tickets',
  T1562: 'Impair defenses',
  T1564: 'Hide artifacts',
  T1566: 'Phishing',
  T1569: 'System services',
  T1588: 'Obtain capabilities',
  T1595: 'Active scanning',
  T1685: 'Disable or modify tools',
  T1686: 'Disable or modify system firewall',
}

const names = (tags: string[]) => tags.filter((t) => t.startsWith('attack.')).map((t) => t.slice('attack.'.length))

// stagesOf returns the keys of the stages that a rule is about.
export function stagesOf(tags: string[]): string[] {
  const found = names(tags)
    .map((n) => n.replaceAll('-', '_')) // Sigma has used both
    .map((n) => (n === 'stealth' || n === 'defense_impairment' ? 'defense_evasion' : n)) // newer versions of ATT&CK split it
    .filter((n) => n in stages)
  return [...new Set(found)]
}

// techniquesOf returns the techniques that a rule is about, with their names.
export function techniquesOf(tags: string[]): string[] {
  return names(tags)
    .filter((n) => /^t\d{4}(\.\d{3})?$/.test(n))
    .map((n) => {
      const id = n.toUpperCase()
      const name = techniques[id.slice(0, 5)]
      return name ? `${id}, ${name}` : id
    })
}
