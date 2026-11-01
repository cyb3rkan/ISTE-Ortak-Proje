/**
 * Written guides for getting a provider API key (shown at
 * `/settings/api-keys/guides/:providerId`).
 *
 * Only guides whose content has been checked against the provider's own
 * pages live here. For the other providers no steps or sign-up links are
 * guessed: the guide page shows the verified official API documentation
 * (`providerCatalog.ts`) and says that the steps are not written yet.
 *
 * Images: a step may carry `image: { src, alt }` (a file under `public/`);
 * a step without one simply renders as text.
 */

import type { ProviderId } from "./providerCatalog";

export interface GuideImage {
  src: string;
  alt: string;
}

export interface GuideStep {
  title: string;
  body: string;
  image?: GuideImage;
}

export interface GuideLink {
  label: string;
  href: string;
}

export interface ProviderGuide {
  providerId: ProviderId;
  links: GuideLink[];
  steps: GuideStep[];
  /** Short note under the steps. */
  note?: string;
}

export const PROVIDER_GUIDES: Readonly<Partial<Record<ProviderId, ProviderGuide>>> = Object.freeze({
  shodan: {
    providerId: "shodan",
    links: [
      { label: "Shodan hesap sayfası", href: "https://account.shodan.io" },
      {
        label: "Shodan resmî yardım sayfası",
        href: "https://help.shodan.io/developer-fundamentals/looking-up-ip-info",
      },
    ],
    steps: [
      {
        title: "Hesap oluşturun veya giriş yapın",
        body: "Shodan hesabınız yoksa Shodan hesap sayfasından bir hesap oluşturun; hesabınız varsa aynı sayfadan giriş yapın.",
      },
      {
        title: "API key alanını bulun",
        body: "Giriş yaptıktan sonra hesap sayfanızda key'inizin gösterildiği bölümü arayın.",
      },
      {
        title: "Key'i kopyalayın",
        body: "API key değerini eksiksiz kopyalayın. Key'i başka kişilerle paylaşmayın.",
      },
      {
        title: "IOC Enricher'a dönün",
        body: "IOC Enricher'daki “API Key'lerim” sayfasına dönün ve key'i Shodan kartındaki alana yapıştırın.",
      },
      {
        title: "Kaydedin ve doğrulayın",
        body: "“Kaydet” düğmesine basın, ardından “Doğrula” ile key'i Shodan'da deneyin. Kayıttan sonra key'in tamamı bir daha gösterilmez; yalnızca durumu ve son 4 karakteri görünür.",
      },
      {
        title: "Sorun çıkarsa kontrol edin",
        body: "Key çalışmazsa eksiksiz kopyalandığını, hesabınızdaki API erişimini ve varsa kullanım limitlerinizi kontrol edin. Shodan kartındaki durum açıklaması ve önerilen adım yol gösterir.",
      },
    ],
    note: "Plan, ücret veya erişim kapsamı hakkında güncel bilgi için Shodan'ın kendi sayfalarına başvurun; bu rehber bu konularda bilgi vermez.",
  },
});
