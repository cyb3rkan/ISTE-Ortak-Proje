import type { ReactNode } from "react";

interface CardProps {
  title?: ReactNode;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}

/** Temel yüzey kartı (cam yüzey) — her dashboard paneli için düzen birimi. */
export function Card({ title, action, children, className = "" }: CardProps) {
  return (
    <section className={`glass ${className}`}>
      {title || action ? (
        <>
          <header className="flex items-center justify-between px-4 py-3">
            {typeof title === "string" ? (
              <h2 className="text-sm font-semibold text-slate-100">{title}</h2>
            ) : (
              title
            )}
            {action}
          </header>
          <div className="divider-fade" aria-hidden="true" />
        </>
      ) : null}
      <div className="p-4">{children}</div>
    </section>
  );
}
