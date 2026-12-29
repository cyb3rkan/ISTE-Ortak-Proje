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

import { CROWDSEC_FREE_MONTHLY_QUERIES } from "./crowdsec";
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
  /** The steps in a few words, shown on the provider's card while it has no key. */
  quickSteps?: readonly string[];
  /** Quota the user should know before adding or checking a key. */
  quotaWarning?: string;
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
        body: "“Kaydet ve doğrula” düğmesine basın. Key önce Shodan'da denenir ve yalnızca geçerliyse kaydedilir. Kayıttan sonra key'in tamamı bir daha gösterilmez; yalnızca durumu ve son 4 karakteri görünür.",
      },
      {
        title: "Sorun çıkarsa kontrol edin",
        body: "Key çalışmazsa eksiksiz kopyalandığını, hesabınızdaki API erişimini ve varsa kullanım limitlerinizi kontrol edin. Shodan kartındaki durum açıklaması ve önerilen adım yol gösterir.",
      },
    ],
    note: "Plan, ücret veya erişim kapsamı hakkında güncel bilgi için Shodan'ın kendi sayfalarına başvurun; bu rehber bu konularda bilgi vermez.",
  },
  // Checked 2026-12-28: https://docs.crowdsec.net/u/console/ip_reputation/api_keys/
  crowdsec: {
    providerId: "crowdsec",
    links: [
      { label: "CrowdSec Console", href: "https://app.crowdsec.net/" },
      {
        label: "CrowdSec resmî yardım sayfası: CTI API Keys",
        href: "https://docs.crowdsec.net/u/console/ip_reputation/api_keys/",
      },
    ],
    quickSteps: [
      "CrowdSec Console'da ücretsiz hesap açın veya giriş yapın.",
      "Settings → CTI API Keys sayfasında “+ New Key”e basın ve ücretsiz seçeneği seçin.",
      "Key'i kopyalayıp aşağıdaki alana yapıştırın.",
    ],
    quotaWarning: `Ücretsiz anahtar ayda ${CROWDSEC_FREE_MONTHLY_QUERIES} sorgu. Her IP analizi ve her key doğrulaması bir sorgu harcar.`,
    steps: [
      {
        title: "Hesap oluşturun veya giriş yapın",
        body: "CrowdSec Console'u açın; hesabınız yoksa ücretsiz bir hesap oluşturun, varsa giriş yapın.",
      },
      {
        title: "CTI API Keys sayfasını açın",
        body: "Console'da Settings → CTI API Keys sayfasına gidin.",
      },
      {
        title: "Ücretsiz key'i oluşturun",
        body: "“+ New Key” düğmesine basın ve kota seçenekleri arasından ücretsiz olanı seçin.",
      },
      {
        title: "Key'i kopyalayın",
        body: "API key değerini eksiksiz kopyalayın. Key'i başka kişilerle paylaşmayın.",
      },
      {
        title: "IOC Enricher'da kaydedin ve doğrulayın",
        body: "“API Key'lerim” sayfasına dönün, key'i CrowdSec kartındaki alana yapıştırın ve “Kaydet ve doğrula” düğmesine basın. Kayıttan sonra yalnızca son 4 karakter görünür.",
      },
    ],
    note: "Kullanılmayan sorgular sonraki aya devretmez. Ücretli planlar için CrowdSec'in kendi sayfalarına başvurun.",
  },
});
