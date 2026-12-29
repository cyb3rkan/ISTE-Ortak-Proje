/**
 * Provider key kaydetme ve doğrulama hatalarının Türkçe metinleri.
 *
 * Sözleşme: docs/tr/security/accounts-api-contract.md. Kaydetme key'i önce
 * provider'da dener; hata kodu gelen her denemede hiçbir şey yazılmamıştır ve
 * önceki key olduğu gibi kalır. Yanıt hiç gelmediyse sonuç bilinmez: o durumda
 * "kaydedilmedi" denmez, liste yenilenir.
 */

import { ApiError, describeError } from "@/lib/api";
import { waitText } from "@/lib/format";
import { problemCode } from "./accountApi";
import type { ProviderKey } from "./providerKeysApi";

export type KeyAction = "save" | "check" | "delete";

export interface KeyFailure {
  /** Sonuç: "Key kaydedilmedi." vb. */
  title: string;
  /** Neden ve ne yapılabileceği. */
  text: string;
  /** Yazılan key alanda kalsın mı (aynı key ile tekrar denenebilir)? */
  keepInput: boolean;
  /** Ekrandaki liste güncel olmayabilir. */
  refresh: boolean;
  /** Önceki key'in durduğu kesin mi? */
  storedKeyUntouched: boolean;
}

const TITLES: Readonly<Record<KeyAction, string>> = {
  save: "Key kaydedilmedi.",
  check: "Key doğrulanamadı.",
  delete: "Key silinemedi.",
};

type Text = (name: string) => string;

/** Provider'ın veya kuralların bu key'i reddi: aynı key ile tekrar denemek sonucu değiştirmez. */
const REFUSED: Readonly<Record<string, Text>> = {
  "provider-key-invalid": (name) =>
    `${name} bu key'i kabul etmedi. Key'i eksiksiz kopyaladığınızdan emin olup yeniden girin.`,
  "provider-key-permission-denied": (name) =>
    `${name} key'i tanıdı ama yetkisi bu sorgu için yetmiyor. ${name} hesabınızdaki planı ve API izinlerini kontrol edin.`,
  "provider-key-in-use": () =>
    "Bu key başka bir hesapta kayıtlı; bir key yalnızca tek hesapta kullanılabilir. Kendi hesabınızdan aldığınız bir key girin.",
};

/** Geçici nedenler: key hakkında bir şey söylemez. */
const TEMPORARY: Readonly<Record<string, Text>> = {
  "provider-key-rate-limited": (name) =>
    `${name}, bu key'in sorgu limitinin dolduğunu bildirdi. Limit yenilenince tekrar deneyin.`,
  "provider-unreachable": (name) =>
    `${name} yanıt vermedi veya bağlantı kurulamadı; sorun key'de olmayabilir. Biraz sonra tekrar deneyin.`,
  "provider-error": (name) =>
    `${name} beklenmeyen bir yanıt verdi; sorun key'de olmayabilir. Biraz sonra tekrar deneyin.`,
  "provider-key-check-busy": () =>
    "Sunucu şu anda yoğun, key denenmek üzere gönderilmedi. Biraz sonra tekrar deneyin.",
};

function rateLimitText(err: ApiError): string {
  const seconds = err.problem?.retry_after_seconds;
  const wait = typeof seconds === "number" && seconds > 0 ? `${waitText(seconds)} sonra` : "Biraz sonra";
  return `Çok sık deneme yaptınız. ${wait} tekrar deneyin.`;
}

export function describeKeyFailure(
  err: unknown,
  action: KeyAction,
  item: Pick<ProviderKey, "provider" | "name">,
): KeyFailure {
  const code = err instanceof ApiError ? problemCode(err.problem?.type) : null;
  const failure = (text: string, over: Partial<KeyFailure> = {}): KeyFailure => ({
    title: TITLES[action], text, keepInput: true, refresh: false, storedKeyUntouched: true, ...over,
  });

  // No answer, a proxy error or an unreadable answer: the outcome is unknown.
  if (!(err instanceof ApiError) || err.status === 200 || (err.status >= 500 && code === null)) {
    return failure(
      action === "save"
        ? "Sunucudan yanıt alınamadı; key'in kaydedilip kaydedilmediği bilinmiyor."
        : "Sunucudan yanıt alınamadı; işlemin sonucu bilinmiyor.",
      { title: "", refresh: true, storedKeyUntouched: false },
    );
  }
  if (err.status === 429) return failure(rateLimitText(err));
  if (code === "provider-key-changed") {
    return failure("Bu provider için kayıtlı key bu sırada değişti veya silindi.", {
      refresh: true, storedKeyUntouched: false,
    });
  }
  if (code === "provider-key-not-configured") {
    return failure("Bu provider için kayıtlı key artık yok.", { refresh: true, storedKeyUntouched: false });
  }
  if (code === "provider-key-rate-limited" && item.provider === "crowdsec") {
    return failure("CrowdSec aylık kotası dolmuş olabilir. Kota yenilenince tekrar deneyin.");
  }
  if (code !== null && Object.hasOwn(REFUSED, code)) return failure(REFUSED[code](item.name), { keepInput: false });
  if (code !== null && Object.hasOwn(TEMPORARY, code)) return failure(TEMPORARY[code](item.name));
  return failure(describeError(err));
}
