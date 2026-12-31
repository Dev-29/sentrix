import type { Overview, Rule } from './api'
import { stages, stagesOf } from './attack'
import { many } from './ui'

// Coverage shows for which stages of an attack there is a rule, and if it is given
// the open alerts, where something is going on.
export function Coverage({ rules, open = [] }: { rules: Rule[]; open?: Overview['open'] }) {
  return (
    <ul className="tactics">
      {Object.entries(stages).map(([key, name]) => {
        const here = rules.filter((r) => stagesOf(r.tags).includes(key))
        const on = here.filter((r) => r.enabled).length
        const alerts = open.filter((o) => here.some((r) => r.id === o.rule_id)).reduce((sum, o) => sum + o.alerts, 0)
        let text = 'No rule'
        if (alerts > 0) text = many(alerts, 'open alert')
        else if (on > 0) text = many(on, 'rule')
        else if (here.length > 0) text = `${many(here.length, 'rule')}, turned off`
        return (
          <li key={key} className={alerts > 0 ? 'hit' : on > 0 ? 'has' : undefined}>
            <b>{name}</b>
            <span>{text}</span>
          </li>
        )
      })}
    </ul>
  )
}

// covered returns how many stages have a rule that is on.
export function covered(rules: Rule[]): number {
  return new Set(rules.filter((r) => r.enabled).flatMap((r) => stagesOf(r.tags))).size
}
