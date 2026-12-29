/**
 * Batch form helpers (spec 2026-11-10): extract IOCs from free text, refang,
 * drop unrecognised lines, load a .txt/.csv file in the browser, live
 * per-line preview and expected provider coverage.
 */
import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import type { ProviderKey } from "@/auth/providerKeysApi";
import { BatchForm } from "@/components/batch/BatchForm";
import type { ProviderKeyGateState } from "@/hooks/useProviderKeyStatus";

const RE_BATCH_INPUT = /her satıra bir/i;
const REPORT = [
  "kaynak 185.220.101.1 -> hxxp://evil-login[.]com/verify",
  "alıcı: finance@example.com",
].join("\n");

function textarea(): HTMLTextAreaElement {
  return screen.getByLabelText(RE_BATCH_INPUT) as HTMLTextAreaElement;
}

async function paste(text: string) {
  await userEvent.click(textarea());
  await userEvent.paste(text);
}

function verified(...providers: string[]): ProviderKeyGateState {
  return {
    kind: "ready",
    verified: providers.map((provider) => ({ provider, status: "verified" }) as unknown as ProviderKey),
  };
}

describe("batch form tools", () => {
  it("extracts indicators from pasted text, one per line", async () => {
    render(<BatchForm onSubmit={vi.fn()} submitting={false} />);
    await paste(REPORT);
    await userEvent.click(screen.getByRole("button", { name: "Metinden IOC çıkar" }));
    expect(textarea()).toHaveValue("185.220.101.1\nhttp://evil-login.com/verify\nfinance@example.com");
  });

  it("refangs in place, drops unrecognised lines and clears", async () => {
    render(<BatchForm onSubmit={vi.fn()} submitting={false} />);
    await paste("evil[.]com\nhello\n8.8.8.8");
    await userEvent.click(screen.getByRole("button", { name: "Defang düzelt" }));
    expect(textarea()).toHaveValue("evil.com\nhello\n8.8.8.8");
    await userEvent.click(screen.getByRole("button", { name: "Geçersizleri kaldır" }));
    expect(textarea()).toHaveValue("evil.com\n8.8.8.8");
    await userEvent.click(screen.getByRole("button", { name: "Temizle" }));
    expect(textarea()).toHaveValue("");
  });

  it("previews every line with what will happen to it", async () => {
    render(<BatchForm onSubmit={vi.fn()} submitting={false} />);
    await paste("185.220.101.1\nhxxp://evil[.]com\n185.220.101.1\nhello");
    const preview = screen.getByRole("region", { name: "Analize girecek" });
    const tags = within(preview).getAllByTestId("batch-preview-tag").map((t) => t.textContent);
    expect(tags).toEqual(["IPv4", "URL · düzeltildi", "tekrar · atlandı", "tanınmadı"]);
    expect(within(preview).getByTestId("batch-count")).toHaveTextContent("3 / 50");
    expect(within(preview).getByText("IPv4 · 1")).toBeInTheDocument();
    expect(within(preview).getByText("URL · 1")).toBeInTheDocument();
  });

  it("warns that unrecognised lines would be sent as they are", async () => {
    render(<BatchForm onSubmit={vi.fn()} submitting={false} />);
    await paste("8.8.8.8");
    expect(screen.queryByTestId("batch-unrecognised-hint")).not.toBeInTheDocument();
    await paste("\nhello\nworld");
    expect(screen.getByTestId("batch-unrecognised-hint")).toHaveTextContent(
      "2 satır tanınmadı",
    );
  });

  it("sends the refanged values", async () => {
    const onSubmit = vi.fn();
    render(<BatchForm onSubmit={onSubmit} submitting={false} />);
    await paste("hxxps://evil[.]com/a\n8.8.8.8");
    await userEvent.click(screen.getByTestId("batch-submit"));
    expect(onSubmit.mock.calls[0][0].iocs).toEqual(["https://evil.com/a", "8.8.8.8"]);
  });

  it("shows the expected coverage for the types in the list", async () => {
    render(<BatchForm onSubmit={vi.fn()} submitting={false} keyState={verified("virustotal")} />);
    await paste("8.8.8.8\nuser@example.com");
    const coverage = screen.getByTestId("batch-coverage");
    expect(coverage).toHaveTextContent("IP 1/5");
    expect(coverage).toHaveTextContent("E-posta 0/1 → sonuç alınamaz");
    expect(coverage).not.toHaveTextContent("Hash");
  });
});

describe("batch form file loading", () => {
  it("reads a .txt file in the browser and appends its indicators", async () => {
    render(<BatchForm onSubmit={vi.fn()} submitting={false} />);
    await paste("8.8.8.8");
    const file = new File(["ioc,note\n1.1.1.1,dns\nevil[.]com,phish\n8.8.8.8,dup\n"], "list.csv", { type: "text/csv" });
    await userEvent.upload(screen.getByLabelText(/dosya seç/i), file);
    await waitFor(() => expect(textarea()).toHaveValue("8.8.8.8\n1.1.1.1\nevil.com"));
    expect(screen.getByTestId("batch-file-status")).toHaveTextContent("list.csv: 2 IOC eklendi");
  });

  it("accepts a dropped file", async () => {
    render(<BatchForm onSubmit={vi.fn()} submitting={false} />);
    const file = new File(["9.9.9.9"], "a.txt", { type: "text/plain" });
    fireEvent.drop(screen.getByTestId("batch-dropzone"), { dataTransfer: { files: [file] } });
    await waitFor(() => expect(textarea()).toHaveValue("9.9.9.9"));
  });

  it("refuses other file types and files over 1 MB", async () => {
    render(<BatchForm onSubmit={vi.fn()} submitting={false} />);
    fireEvent.drop(screen.getByTestId("batch-dropzone"), {
      dataTransfer: { files: [new File(["x"], "malware.exe")] },
    });
    expect(await screen.findByTestId("batch-file-status")).toHaveTextContent("Yalnızca .txt veya .csv");
    const big = new File(["a".repeat(1024 * 1024 + 1)], "big.txt", { type: "text/plain" });
    fireEvent.drop(screen.getByTestId("batch-dropzone"), { dataTransfer: { files: [big] } });
    await waitFor(() => expect(screen.getByTestId("batch-file-status")).toHaveTextContent("1 MB"));
    expect(textarea()).toHaveValue("");
  });

  it("says so when a file has no indicators", async () => {
    render(<BatchForm onSubmit={vi.fn()} submitting={false} />);
    fireEvent.drop(screen.getByTestId("batch-dropzone"), {
      dataTransfer: { files: [new File(["merhaba"], "notes.txt", { type: "text/plain" })] },
    });
    expect(await screen.findByTestId("batch-file-status")).toHaveTextContent("IOC bulunamadı");
  });
});

describe("batch form log extraction", () => {
  const extract = () => userEvent.click(screen.getByRole("button", { name: "Metinden IOC çıkar" }));

  it("says how many internal addresses were left out", async () => {
    render(<BatchForm onSubmit={vi.fn()} submitting={false} />);
    await paste("srcip=192.168.1.5 dstip=185.220.101.47 gw=10.0.0.1");
    await extract();
    expect(textarea()).toHaveValue("185.220.101.47");
    const status = screen.getByTestId("batch-file-status");
    expect(status).toHaveTextContent("1 IOC çıkarıldı");
    expect(status).toHaveTextContent("2 iç ağ veya ayrılmış adres atlandı");
  });

  it("keeps the text when nothing can be added", async () => {
    render(<BatchForm onSubmit={vi.fn()} submitting={false} />);
    await paste("srcip=192.168.1.5");
    await extract();
    expect(textarea()).toHaveValue("srcip=192.168.1.5");
    expect(screen.getByTestId("batch-file-status")).toHaveTextContent("IOC bulunamadı");
    expect(screen.getByTestId("batch-file-status")).toHaveTextContent("1 iç ağ");
  });

  it("counts them for a loaded file too", async () => {
    render(<BatchForm onSubmit={vi.fn()} submitting={false} />);
    const file = new File(["src=10.0.0.1 dst=9.9.9.9:53"], "fw.txt", { type: "text/plain" });
    fireEvent.drop(screen.getByTestId("batch-dropzone"), { dataTransfer: { files: [file] } });
    await waitFor(() => expect(textarea()).toHaveValue("9.9.9.9"));
    expect(screen.getByTestId("batch-file-status")).toHaveTextContent("1 iç ağ");
  });

  it("does not render a row for every line of a long paste", async () => {
    render(<BatchForm onSubmit={vi.fn()} submitting={false} />);
    fireEvent.change(textarea(), { target: { value: Array.from({ length: 5000 }, (_, i) => `satır ${i}`).join("\n") } });
    expect(screen.getAllByTestId("batch-preview-row")).toHaveLength(200);
    expect(screen.getByTestId("batch-preview-more")).toHaveTextContent("4.800 satır daha");
  });
});
