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
  T1070: 'Indicator removal',
  T1078: 'Valid accounts',
  T1098: 'Account manipulation',
  T1110: 'Brute force',
  T1136: 'Create account',
  T1190: 'Exploit public-facing application',
  T1548: 'Abuse elevation control mechanism',
  T1552: 'Unsecured credentials',
  T1562: 'Impair defenses',
  T1595: 'Active scanning',
}

const names = (tags: string[]) => tags.filter((t) => t.startsWith('attack.')).map((t) => t.slice('attack.'.length))

// stagesOf returns the keys of the stages that a rule is about.
export function stagesOf(tags: string[]): string[] {
  return names(tags)
    .map((n) => n.replaceAll('-', '_')) // Sigma has used both
    .filter((n) => n in stages)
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
