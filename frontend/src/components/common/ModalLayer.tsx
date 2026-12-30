/**
 * Full-screen layer for a dialog. It is mounted on <body>: inside a glass
 * card (`backdrop-filter`) a `fixed` element is laid out against that card
 * and covers only it. While it is open the rest of the page is `inert` (no
 * clicks, no focus) and Tab stays inside. Closing on Escape and giving the
 * focus back are up to the caller, once the layer has gone.
 */
import { useLayoutEffect, useRef, type KeyboardEvent, type ReactNode } from "react";
import { createPortal } from "react-dom";

import { usePanel } from "@/components/layout/navigation";

const LAYER = "data-modal-layer";
const FOCUSABLE = "a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled])";

/** Page-wide shortcuts must not open something behind the dialog. */
export function isModalOpen(): boolean {
  return document.querySelector(`[${LAYER}]`) !== null;
}

function keepTabInside(event: KeyboardEvent<HTMLDivElement>): void {
  if (event.key !== "Tab") return;
  const items = [...event.currentTarget.querySelectorAll<HTMLElement>(FOCUSABLE)];
  const first = items[0];
  const last = items[items.length - 1];
  if (!first || !last) return;
  const leaving = event.shiftKey ? first : last;
  if (document.activeElement !== leaving) return;
  event.preventDefault();
  (event.shiftKey ? last : first).focus();
}

interface ModalLayerProps {
  children: ReactNode;
}

export function ModalLayer({ children }: ModalLayerProps) {
  const layer = useRef<HTMLDivElement>(null);
  // Outside the shell: repeat its accent colour.
  const panel = usePanel();

  useLayoutEffect(() => {
    const behind = [...document.body.children].filter((el) => el !== layer.current && !el.hasAttribute("inert"));
    behind.forEach((el) => el.setAttribute("inert", ""));
    return () => behind.forEach((el) => el.removeAttribute("inert"));
  }, []);

  return createPortal(
    <div
      ref={layer}
      {...{ [LAYER]: "" }}
      data-panel={panel ?? undefined}
      onKeyDown={keepTabInside}
      // A click on the dark area must not take the focus out of the dialog.
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) event.preventDefault();
      }}
      className="fixed inset-0 z-[60] flex overflow-y-auto bg-black/60 p-4"
    >
      {children}
    </div>,
    document.body,
  );
}
