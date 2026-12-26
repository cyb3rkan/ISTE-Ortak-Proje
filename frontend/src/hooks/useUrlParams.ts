import { useCallback, useRef } from "react";
import { useSearchParams } from "react-router";

export type ParamsUpdater = (
  next: (current: URLSearchParams) => URLSearchParams,
  options?: { replace?: boolean },
) => void;

/**
 * `useSearchParams` whose updater always starts from the latest requested
 * URL, not from the last rendered one. React Router's functional setter
 * receives the params of the last render, so two quick changes (a click and
 * a keystroke before the re-render) would otherwise drop the first one.
 */
export function useUrlParams(): [URLSearchParams, ParamsUpdater] {
  const [params, setParams] = useSearchParams();
  const latest = useRef(params);
  const rendered = useRef(params.toString());
  if (params.toString() !== rendered.current) {
    rendered.current = params.toString();
    latest.current = params;
  }

  const update = useCallback<ParamsUpdater>(
    (next, options) => {
      const value = next(new URLSearchParams(latest.current));
      latest.current = value;
      setParams(value, { replace: options?.replace ?? false });
    },
    [setParams],
  );
  return [params, update];
}
