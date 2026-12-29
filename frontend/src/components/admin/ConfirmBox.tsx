/**
 * Satır içi onay. Açılınca odak "Vazgeç"tedir (yanlışlıkla Enter işlemi
 * başlatmasın); Esc yalnızca bu onayı kapatır, içinde durduğu paneli değil.
 */
import { useEffect, useRef, type ReactNode } from "react";

import { BTN } from "./adminShared";

interface Props {
  question: string;
  confirmLabel: string;
  onConfirm: () => void;
  onCancel: () => void;
  children?: ReactNode;
  testId?: string;
}

export function ConfirmBox({ question, confirmLabel, onConfirm, onCancel, children, testId }: Props) {
  const cancelRef = useRef<HTMLButtonElement>(null);
  useEffect(() => cancelRef.current?.focus(), []);

  return (
    <div
      role="group"
      aria-label={question}
      data-testid={testId}
      className="space-y-2"
      onKeyDown={(e) => {
        if (e.key !== "Escape") return;
        e.preventDefault();
        e.stopPropagation();
        onCancel();
      }}
    >
      <p className="wrap-anywhere text-sm text-slate-200">{question}</p>
      {children}
      <div className="flex gap-2">
        <button ref={cancelRef} type="button" onClick={onCancel} className={`${BTN} flex-1`}>
          Vazgeç
        </button>
        <button type="button" onClick={onConfirm} className={`${BTN} flex-1 border-risk-medium/50 text-risk-medium`}>
          {confirmLabel}
        </button>
      </div>
    </div>
  );
}
