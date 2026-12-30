/** İki hesap rolünden birini seçen düğme görünümlü radyo grubu. */
import { roleLabel } from "@/auth/roleLabels";

import type { AccountRole } from "./adminShared";

interface Props {
  label: string;
  name: string;
  roles: readonly AccountRole[];
  value: AccountRole;
  disabled: boolean;
  onChange: (role: AccountRole) => void;
}

export function RolePicker({ label, name, roles, value, disabled, onChange }: Props) {
  return (
    <fieldset disabled={disabled}>
      <legend className="sr-only">{label}</legend>
      <div className="grid grid-cols-2 gap-1.5" role="radiogroup" aria-label={label}>
        {roles.map((r) => (
          <label
            key={r}
            className={`flex min-h-10 cursor-pointer items-center justify-center rounded-lg border px-1 text-center text-xs transition has-[:disabled]:cursor-not-allowed has-[:disabled]:opacity-50 has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-accent ${
              value === r ? "border-accent bg-accent/15 text-slate-100" : "border-surface-border text-slate-300 hover:border-accent/40"
            }`}
          >
            <input type="radio" name={name} value={r} checked={value === r} onChange={() => onChange(r)} className="sr-only" />
            {roleLabel(r)}
          </label>
        ))}
      </div>
    </fieldset>
  );
}
