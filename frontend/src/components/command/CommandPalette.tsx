/**
 * Command palette (design D · Spotlight): Ctrl/⌘+K from anywhere.
 *
 * Typing an indicator offers "Analiz et: …" first; choosing it opens
 * /analyze with `state.intent` so the analysis page runs it (the page still
 * applies the provider-key gate). Any other text filters the pages of the
 * navigation. Administrators do not analyse: for them it only finds pages.
 * The palette only navigates — it never calls the API itself.
 */
import { createContext, useCallback, useContext, useEffect, useId, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import { useNavigate } from "react-router";

import { useAuth } from "@/auth/useAuth";
import { Icon } from "@/components/common/Icon";
import { isModalOpen } from "@/components/common/ModalLayer";
import type { IconName } from "@/components/common/Icon";
import { useNavItems, usePanel } from "@/components/layout/navigation";
import { useHotkeys } from "@/hooks/useHotkeys";

/** Navigation state that asks the analysis page to run an indicator. */
export interface AnalyzeIntent {
  ioc: string;
  autorun: true;
}

interface PaletteApi {
  open: () => void;
  close: () => void;
  isOpen: boolean;
}

const PaletteContext = createContext<PaletteApi>({ open: () => undefined, close: () => undefined, isOpen: false });

export function useCommandPalette(): PaletteApi {
  return useContext(PaletteContext);
}

interface Command {
  id: string;
  label: string;
  hint: string;
  icon: IconName;
  run: () => void;
}

const MAX_IOC_LENGTH = 2048;

/** Case- and dotted/dotless-i-insensitive form for matching ("API" ~ "api", "İ" ~ "i"). */
function fold(text: string): string {
  return text.toLocaleLowerCase("tr").replace(/ı/g, "i");
}

/** Does the text look like an indicator rather than a page name? */
function looksLikeIndicator(text: string): boolean {
  return /[.:/@]/.test(text) || /^[a-f0-9]{32,}$/i.test(text);
}

function Palette({ onClose }: { onClose: () => void }) {
  const navigate = useNavigate();
  const { main, account } = useNavItems();
  const pagesOnly = usePanel() !== null;
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const listId = useId();

  useEffect(() => {
    inputRef.current?.focus();
  }, []);

  const commands = useMemo<Command[]>(() => {
    const text = query.trim();
    const needle = fold(text);
    const pages: Command[] = [...main, ...account]
      .filter((item) => !needle || fold(item.label).includes(needle))
      .map((item) => ({
        id: `page-${item.to}`,
        label: item.label,
        hint: "Sayfaya git",
        icon: item.icon,
        run: () => navigate(item.to),
      }));
    if (pagesOnly || !text || text.length > MAX_IOC_LENGTH) return pages;
    const analyze: Command = {
      id: "analyze",
      label: `Analiz et: ${text}`,
      hint: "IOC analizi",
      icon: "search",
      run: () => {
        const intent: AnalyzeIntent = { ioc: text, autorun: true };
        navigate("/analyze", { state: { intent } });
      },
    };
    return looksLikeIndicator(text) || pages.length === 0 ? [analyze, ...pages] : [...pages, analyze];
  }, [query, main, account, navigate, pagesOnly]);

  const current = Math.min(active, Math.max(commands.length - 1, 0));

  function choose(command: Command | undefined) {
    if (!command) return;
    onClose();
    command.run();
  }

  function onKeyDown(event: React.KeyboardEvent<HTMLInputElement>) {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      setActive((current + 1) % Math.max(commands.length, 1));
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      setActive((current - 1 + commands.length) % Math.max(commands.length, 1));
    } else if (event.key === "Enter") {
      event.preventDefault();
      choose(commands[current]);
    } else if (event.key === "Escape") {
      event.preventDefault();
      onClose();
    } else if (event.key === "Tab") {
      event.preventDefault(); // focus stays in the dialog
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center bg-black/45 px-4 pt-[12vh] backdrop-blur-sm" onMouseDown={onClose}>
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Komut paleti"
        className="glass-strong w-full max-w-xl overflow-hidden"
        onMouseDown={(event) => event.stopPropagation()}
      >
        <div className="flex items-center gap-3 px-4 py-3">
          <Icon name="search" className="h-5 w-5 text-(--accent-soft)" />
          <input
            ref={inputRef}
            role="combobox"
            aria-expanded="true"
            aria-controls={listId}
            aria-activedescendant={commands[current] ? `${listId}-${current}` : undefined}
            aria-label={pagesOnly ? "Sayfa ara" : "IOC ara veya sayfa seç"}
            placeholder={pagesOnly ? "Sayfa adı yazın…" : "IP, domain, URL, hash, e-posta… ya da sayfa adı"}
            value={query}
            maxLength={MAX_IOC_LENGTH}
            onChange={(event) => {
              setQuery(event.target.value);
              setActive(0);
            }}
            onKeyDown={onKeyDown}
            spellCheck={false}
            autoComplete="off"
            className="min-w-0 flex-1 bg-transparent font-mono text-sm text-slate-100 placeholder:font-sans placeholder:text-slate-500 focus:outline-hidden"
          />
          <span className="kbd">Esc</span>
        </div>
        <div className="divider-fade" aria-hidden="true" />
        <ul id={listId} role="listbox" aria-label="Komutlar" className="max-h-80 overflow-y-auto p-2">
          {commands.map((command, index) => (
            <li
              key={command.id}
              id={`${listId}-${index}`}
              role="option"
              aria-selected={index === current}
              onMouseEnter={() => setActive(index)}
              onClick={() => choose(command)}
              className={`flex cursor-pointer items-center gap-3 rounded-lg px-3 py-2 text-sm ${
                index === current
                  ? "bg-[linear-gradient(90deg,rgb(var(--accent-rgb)/0.3),rgb(var(--accent-rgb)/0.06))] text-white"
                  : "text-slate-300"
              }`}
            >
              <Icon name={command.icon} className="h-4 w-4 text-(--accent-soft)" />
              <span className="min-w-0 flex-1 truncate">{command.label}</span>
              <span className="text-xs text-slate-400">{command.hint}</span>
            </li>
          ))}
          {commands.length === 0 ? (
            <li className="px-3 py-2 text-sm text-slate-400">Eşleşen bir sayfa yok.</li>
          ) : null}
        </ul>
        <div className="divider-fade" aria-hidden="true" />
        <p className="flex gap-4 px-4 py-2 text-xs text-slate-400">
          <span><span className="kbd">↑↓</span> seç</span>
          <span><span className="kbd">Enter</span> aç</span>
          <span><span className="kbd">Ctrl K</span> aç / kapat</span>
        </p>
      </div>
    </div>
  );
}

export function CommandPaletteProvider({ children }: { children: ReactNode }) {
  const [isOpen, setOpen] = useState(false);
  const returnFocus = useRef<HTMLElement | null>(null);
  // No pages to offer before the role is known.
  const ready = useAuth().status !== "unknown";

  const open = useCallback(() => {
    if (!ready || isModalOpen()) return;
    returnFocus.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    setOpen(true);
  }, [ready]);

  const close = useCallback(() => {
    setOpen(false);
    const target = returnFocus.current;
    returnFocus.current = null;
    // After the dialog unmounts, give focus back if that element still exists.
    window.setTimeout(() => {
      if (target && target.isConnected) target.focus();
    }, 0);
  }, []);

  useHotkeys({ "mod+k": () => (isOpen ? close() : open()) });

  const api = useMemo(() => ({ open, close, isOpen }), [open, close, isOpen]);
  return (
    <PaletteContext.Provider value={api}>
      {children}
      {isOpen ? <Palette onClose={close} /> : null}
    </PaletteContext.Provider>
  );
}
