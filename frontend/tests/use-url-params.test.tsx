/**
 * useUrlParams: iki hızlı değişiklik (yeniden çizimden önce) birbirini silmez.
 * React Router'ın kendi işlevsel güncelleyicisi son çizimdeki adresi verdiği
 * için bu durumda ilk değişiklik kaybolurdu.
 */
import { describe, expect, it } from "vitest";
import { act, render } from "@testing-library/react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router";

import { useUrlParams, type ParamsUpdater } from "@/hooks/useUrlParams";

let update!: ParamsUpdater;
let search = "";

function Probe() {
  const [, set] = useUrlParams();
  update = set;
  search = useLocation().search;
  return null;
}

describe("useUrlParams", () => {
  it("art arda iki güncellemeyi korur", () => {
    render(
      <MemoryRouter initialEntries={["/x?tab=audit"]}>
        <Routes>
          <Route path="*" element={<Probe />} />
        </Routes>
      </MemoryRouter>,
    );
    act(() => {
      update((p) => {
        p.set("group", "security");
        return p;
      });
      update((p) => {
        p.set("from", "2026-12-26");
        return p;
      }, { replace: true });
    });
    expect(new URLSearchParams(search).toString()).toBe("tab=audit&group=security&from=2026-12-26");
  });
});
