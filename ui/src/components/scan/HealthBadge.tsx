import { useT } from "../../i18n";
import { healthBadgeClass } from "../../lib/formatters";
import type { RecoveryHealth } from "../../types/ipc";

interface HealthBadgeProps {
  health: RecoveryHealth;
}

export function HealthBadge({ health }: HealthBadgeProps) {
  const t = useT();
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium ${healthBadgeClass(health)}`}
    >
      {t(`health.${health}`)}
    </span>
  );
}
