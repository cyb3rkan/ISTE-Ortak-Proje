/** Sistem Yöneticisi ana sayfasındaki "Yapay zekâ yorumu" kartı (sahte fetch). */
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("@/lib/config", async () => {
  const actual = await vi.importActual<typeof import("@/lib/config")>("@/lib/config");
  return { ...actual, config: { ...actual.config, authMode: "jwt" } };
});

import { limitProblem } from "@/components/admin/AiSettingsCard";
import {
  AI_STATUS, EMPTY_AUDIT, MANAGER, SHELL_ROUTES, SYSTEM, SYSTEM_STATUS, json, problem, renderPages, stubApi, type Reply,
} from "./support/adminHarness";

const PUT = "PUT /admin/settings/ai";
function open(more: Record<string, Reply> = {}) {
  const api = stubApi({
    ...SHELL_ROUTES, "GET /admin/system": json(SYSTEM_STATUS), "GET /admin/users": json({ users: [] }), "GET /admin/audit": EMPTY_AUDIT, ...more,
  });
  renderPages(SYSTEM, "/");
  return api;
}
const card = async () => {
  const el = await screen.findByTestId("system-ai");
  await within(el).findByText("Son çağrı");
  return el;
};
const sent = (calls: ReturnType<typeof stubApi>["calls"], n = 0) => JSON.parse(String(calls(PUT)[n].init.body));

afterEach(() => vi.unstubAllGlobals());

describe("Yapay zekâ yorumu kartı", () => {
  it("key, anahtar, son çağrı, kullanım ve limitleri gösterir; eski kutu kalkmıştır", async () => {
    open();
    const el = await card();
    for (const text of ["Açık", "Key var", "Başarılı", "4 / 40", "Yenilenme:", "llama-test"]) expect(el).toHaveTextContent(text);
    expect(el).toHaveTextContent(/11[.,]?100/);
    expect(screen.getByTestId("system-summary")).not.toHaveTextContent("Yapay zekâ");
    expect(within(el).queryByRole("alert")).not.toBeInTheDocument();
  });

  it("kapatmayı onaylatır, sonucu yazar", async () => {
    const { calls } = open({ [PUT]: json({ ...AI_STATUS, enabled: false, available: false }) });
    const el = await card();
    await userEvent.click(within(el).getByRole("button", { name: "Yapay zekâyı kapat" }));
    expect(calls(PUT)).toHaveLength(0);
    await userEvent.click(within(el).getByRole("button", { name: "Evet, kapat" }));
    expect(await within(el).findByText("Yapay zekâ yorumu kapatıldı.")).toBeInTheDocument();
    expect(sent(calls)).toEqual({ enabled: false });
    expect(within(el).getByRole("button", { name: "Yapay zekâyı aç" })).toBeEnabled();
  });

  it("limitleri doğrular, sonra yalnızca limitleri gönderir", async () => {
    const { calls } = open({ [PUT]: json({ ...AI_STATUS, limits: { user_daily: 20, server_daily: 50 } }) });
    const el = await card();
    const user = within(el).getByLabelText(/Kullanıcı başına/);
    const server = within(el).getByLabelText(/Sunucu geneli/);
    const save = within(el).getByRole("button", { name: "Limitleri kaydet" });
    expect(save).toBeDisabled();
    fireEvent.change(user, { target: { value: "60" } });
    await userEvent.click(save);
    expect(within(el).getByRole("alert")).toHaveTextContent("sunucu limitini aşamaz");
    expect(calls(PUT)).toHaveLength(0);
    fireEvent.change(user, { target: { value: "20" } });
    fireEvent.change(server, { target: { value: "50" } });
    await userEvent.click(save);
    expect(await within(el).findByText("Günlük limitler kaydedildi.")).toBeInTheDocument();
    expect(sent(calls)).toEqual({ user_daily_limit: 20, server_daily_limit: 50 });
    expect(el).toHaveTextContent("4 / 50");
  });

  it.each([
    ["10", "40", null], ["1", "1", null], ["100", "1000", null],
    ["0", "40", /1 ile 100/], ["101", "1000", /1 ile 100/], ["1.5", "40", /1 ile 100/], ["", "40", /1 ile 100/], ["-1", "40", /1 ile 100/],
    ["10", "1001", /1 ile 1000/], ["10", "", /1 ile 1000/], ["41", "40", /aşamaz/],
  ] as const)("limit kuralı: %s / %s", (user, server, expected) => {
    const got = limitProblem(user, server);
    if (expected === null) expect(got).toBeNull();
    else expect(got).toMatch(expected);
  });

  it("reddedilen key için belirgin uyarı verir", async () => {
    open({ "GET /admin/ai": json({ ...AI_STATUS, last_call: { result: "key_rejected", at: "2026-12-30T08:00:00Z" } }) });
    expect(within(await card()).getByRole("alert")).toHaveTextContent("key'i reddetti");
  });

  it.each([
    ["key yoksa", { key_configured: false, available: false, last_call: null }, /tanımlı değil/],
    ["sunucu ayarında kapalıysa", { available: false }, /sunucu ayarında kapalı/],
  ])("%s bunu söyler", async (_n, over, text) => {
    open({ "GET /admin/ai": json({ ...AI_STATUS, ...over }) });
    expect(await card()).toHaveTextContent(text);
  });

  it("durum okunamazsa yalnızca kart hata verir", async () => {
    open({ "GET /admin/ai": problem("authentication-unavailable", 503) });
    const el = await screen.findByTestId("system-ai");
    expect(await within(el).findByRole("alert")).toBeInTheDocument();
    expect(screen.getByTestId("system-registration")).toBeInTheDocument();
  });

  it("Yönetici'nin ana sayfasında kart ve isteği yoktur", async () => {
    const { calls } = stubApi({ ...SHELL_ROUTES, "GET /admin/users": json({ users: [] }), "GET /admin/audit": EMPTY_AUDIT });
    renderPages(MANAGER, "/");
    await screen.findByTestId("admin-tiles");
    await waitFor(() => expect(screen.queryByTestId("system-ai")).not.toBeInTheDocument());
    expect(calls("GET /admin/ai")).toHaveLength(0);
  });
});
