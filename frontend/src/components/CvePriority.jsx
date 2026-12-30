import { CVE_SEVERITY_COLORS } from "../theme.js";
import { PRIORITY_LEVELS } from "../selectors.js";
import { currentLocale, tr } from "../i18n/core.js";

// Même échelle rouge → gris que la sévérité (charte : une gravité garde sa couleur partout).
const COLORS = {
  P0: CVE_SEVERITY_COLORS.Critical,
  P1: CVE_SEVERITY_COLORS.High,
  P2: CVE_SEVERITY_COLORS.Medium,
  P3: CVE_SEVERITY_COLORS.Low,
  P4: CVE_SEVERITY_COLORS.Unknown,
};

function deadline({ sla_days: days }) {
  if (days === null) return tr("prio.noDeadline");
  return days === 1 ? tr("prio.within24h") : tr("prio.withinDays", { days });
}

/** Niveau P0 à P4 calculé par `backend/common/cve_priority.py`. */
export function PriorityBadge({ priority }) {
  if (!priority) {
    return (
      <span className="cve-prio" style={{ "--prio": COLORS.P4 }} title={tr("prio.unavailable")}>
        —
      </span>
    );
  }
  return (
    <span className="cve-prio" style={{ "--prio": COLORS[priority.level] }} title={deadline(priority)}>
      {priority.level}
    </span>
  );
}

/** Filtre par niveau, avec le nombre de CVE de chacun. */
export function PriorityFilter({ counts, value, onChange }) {
  return (
    <div className="cve-prio-filter" role="group" aria-label={tr("prio.filterAria")}>
      {PRIORITY_LEVELS.map((level) => (
        <button
          key={level}
          type="button"
          className={`cve-prio-chip${value === level ? " on" : ""}`}
          style={{ "--prio": COLORS[level] }}
          aria-pressed={value === level}
          onClick={() => onChange(value === level ? null : level)}
        >
          {level} <b>{counts[level].toLocaleString(currentLocale())}</b>
        </button>
      ))}
    </div>
  );
}

function exploitText({ kev, epss }) {
  if (kev) return tr("prio.exploit.kev");
  if (epss === null) return tr("prio.exploit.none");
  return tr("prio.exploit.2", { pct: Math.round(epss * 100) });
}

/** Le calcul en clair : contexte × sévérité × exploitabilité = score, et le délai qui en découle. */
export function PriorityMatrix({ priority }) {
  if (!priority) return <p className="cve-prio-note">{tr("prio.unavailable")}</p>;
  const factors = [
    ["context", priority.context, tr(`prio.context.${priority.context}`)],
    ["severity", priority.severity, tr(`prio.severity.${priority.severity}`)],
    ["exploit", priority.exploit, exploitText(priority)],
  ];
  return (
    <section className="cve-prio-matrix" style={{ "--prio": COLORS[priority.level] }} aria-label={tr("prio.title")}>
      <div className="cve-prio-verdict">
        <PriorityBadge priority={priority} />
        <b>{deadline(priority)}</b>
        <span>{tr("prio.score", { score: priority.score })}</span>
      </div>
      <dl className="cve-prio-factors">
        {factors.map(([key, value, text]) => (
          <div key={key}>
            <dt>{tr(`prio.factor.${key}`)}</dt>
            <dd>
              <b>{value}</b> {text}
            </dd>
          </div>
        ))}
      </dl>
    </section>
  );
}
