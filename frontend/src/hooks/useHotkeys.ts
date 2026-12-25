/**
 * Global keyboard shortcuts.
 *
 * Keys: "mod+k" (Ctrl or ⌘ + K) or a single letter ("c", "t", "i").
 * Single-letter shortcuts never fire while the user types in a field
 * (input, textarea, select, contenteditable) or with a modifier held, so the
 * letter always reaches the field. "mod+…" shortcuts work everywhere.
 */
import { useEffect, useRef } from "react";

export type HotkeyHandler = (event: KeyboardEvent) => void;

function isEditable(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  if (target.isContentEditable) return true;
  return ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName);
}

function matches(binding: string, event: KeyboardEvent): boolean {
  const key = event.key.toLowerCase();
  if (binding.startsWith("mod+")) {
    return (event.ctrlKey || event.metaKey) && !event.altKey && key === binding.slice(4);
  }
  if (event.ctrlKey || event.metaKey || event.altKey) return false;
  if (isEditable(event.target)) return false;
  return key === binding;
}

export function useHotkeys(bindings: Record<string, HotkeyHandler>, enabled = true): void {
  // Latest handlers without re-subscribing on every render.
  const ref = useRef(bindings);
  ref.current = bindings;

  useEffect(() => {
    if (!enabled) return undefined;
    function onKeyDown(event: KeyboardEvent) {
      if (event.defaultPrevented || event.isComposing) return;
      for (const [binding, handler] of Object.entries(ref.current)) {
        if (matches(binding, event)) {
          event.preventDefault();
          handler(event);
          return;
        }
      }
    }
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [enabled]);
}
