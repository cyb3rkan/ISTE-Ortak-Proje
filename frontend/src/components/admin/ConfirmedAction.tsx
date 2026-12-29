/**
 * Açıklama + düğme → satır içi onay → tek cümlelik sonuç. Düğme
 * kullanılamıyorsa nedeni yanında yazar. Odak: vazgeçince düğmeye, işlem
 * bitince sonuca gider.
 */
import { useEffect, useId, useRef, useState } from "react";

import { describeAdminError } from "@/auth/adminUsersApi";

import { ConfirmBox } from "./ConfirmBox";
import { BTN } from "./adminShared";

export interface ActionResult {
  text: string;
  warning?: string;
}

interface Props {
  title: string;
  description: string;
  /** Why the action cannot be used now; shown instead of the description. */
  unavailable?: string | null;
  disabled?: boolean;
  buttonLabel: string;
  question: string;
  confirmLabel: string;
  run: () => Promise<ActionResult>;
  describeError?: (err: unknown) => string;
}

type Phase =
  | { kind: "idle" | "confirming" | "busy" }
  | { kind: "done"; result: ActionResult }
  | { kind: "failed"; message: string };

export function ConfirmedAction({
  title, description, unavailable = null, disabled = false, buttonLabel, question, confirmLabel, run,
  describeError = describeAdminError,
}: Props) {
  const descriptionId = useId();
  const buttonRef = useRef<HTMLButtonElement>(null);
  const resultRef = useRef<HTMLDivElement>(null);
  const cancelled = useRef(false);
  const [phase, setPhase] = useState<Phase>({ kind: "idle" });

  useEffect(() => {
    if (phase.kind === "idle" && cancelled.current) buttonRef.current?.focus();
    if (phase.kind === "done" || phase.kind === "failed") resultRef.current?.focus();
    cancelled.current = false;
  }, [phase]);

  async function confirm() {
    setPhase({ kind: "busy" });
    try {
      setPhase({ kind: "done", result: await run() });
    } catch (err) {
      setPhase({ kind: "failed", message: describeError(err) });
    }
  }

  return (
    <div className="space-y-2">
      {phase.kind === "confirming" ? (
        <ConfirmBox
          question={question}
          confirmLabel={confirmLabel}
          onConfirm={() => void confirm()}
          onCancel={() => {
            cancelled.current = true;
            setPhase({ kind: "idle" });
          }}
        />
      ) : (
        <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2">
          <div className="min-w-40 flex-1">
            <p className="text-sm font-medium text-slate-100">{title}</p>
            <p id={descriptionId} className={`text-xs ${unavailable ? "text-amber-200" : "text-slate-400"}`}>
              {unavailable ?? description}
            </p>
          </div>
          <button
            ref={buttonRef}
            type="button"
            disabled={disabled || unavailable !== null || phase.kind === "busy"}
            aria-describedby={descriptionId}
            onClick={() => setPhase({ kind: "confirming" })}
            className={BTN}
          >
            {phase.kind === "busy" ? "İşleniyor…" : buttonLabel}
          </button>
        </div>
      )}
      {phase.kind === "done" ? (
        <div ref={resultRef} tabIndex={-1} role="status" className="space-y-1 text-sm outline-none">
          <p className="text-emerald-300">{phase.result.text}</p>
          {phase.result.warning ? (
            <p className="rounded-lg border border-amber-500/30 bg-amber-500/5 px-3 py-2 text-amber-200">{phase.result.warning}</p>
          ) : null}
        </div>
      ) : null}
      {phase.kind === "failed" ? (
        <div ref={resultRef} tabIndex={-1} role="alert" className="text-sm text-red-300 outline-none">
          {phase.message}
        </div>
      ) : null}
    </div>
  );
}
