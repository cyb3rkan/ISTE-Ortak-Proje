/**
 * How to get each provider's API key: the sign-up page, the page that holds
 * the key, a tip and the free quota. The only place for this information; the
 * API key page and `/settings/api-keys/guides/:providerId` both read it.
 *
 * The links are fixed addresses: never add a user name, key or anything else
 * to them, and do not guess new ones. Written steps exist only where they were
 * checked against the provider's own pages; elsewhere the guide page says that
 * they are not written yet.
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
  signupUrl: string;
  /** Page that shows or creates the key, once signed in. */
  keyUrl: string;
  tip?: string;
  /** Free quota; left out where it is not known. */
  quota?: string;
  /** The quota is small enough to matter while a key is in use: keep it on the card. */
  quotaStaysVisible?: boolean;
  /** Marked in the key list as a good first provider. */
  startHere?: boolean;
  /** Further official pages (help), next to the API documentation. */
  links?: readonly GuideLink[];
  steps?: readonly GuideStep[];
  /** Short note under the steps. */
  note?: string;
}

export const PROVIDER_GUIDES: Readonly<Record<ProviderId, ProviderGuide>> = Object.freeze({
  virustotal: {
    providerId: "virustotal",
    signupUrl: "https://www.virustotal.com/gui/join-us",
    keyUrl: "https://www.virustotal.com/gui/my-apikey",
    quota: "Ücretsiz, günde 500 sorgu.",
    startHere: true,
  },
  abuseipdb: {
    providerId: "abuseipdb",
    signupUrl: "https://www.abuseipdb.com/register",
    keyUrl: "https://www.abuseipdb.com/account/api/keys",
    tip: "“Create API Key” düğmesine basın.",
    quota: "Ücretsiz, günde 1.000 sorgu.",
    startHere: true,
  },
  shodan: {
    providerId: "shodan",
    signupUrl: "https://account.shodan.io/register",
    keyUrl: "https://account.shodan.io",
    links: [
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
  // Not verified yet: what the key page looks like after signing in.
  otx: {
    providerId: "otx",
    signupUrl: "https://otx.alienvault.com/#signup",
    keyUrl: "https://otx.alienvault.com/settings",
    tip: "“OTX Key” alanını kopyalayın.",
  },
  // Checked 2026-12-28: https://docs.crowdsec.net/u/console/ip_reputation/api_keys/
  crowdsec: {
    providerId: "crowdsec",
    signupUrl: "https://app.crowdsec.net/sign-up",
    keyUrl: "https://app.crowdsec.net/settings/cti-api-keys",
    tip: "“+ New Key” düğmesine basın, ücretsiz seçeneği seçin.",
    quota: `Ücretsiz, ayda ${CROWDSEC_FREE_MONTHLY_QUERIES} sorgu. Her doğrulama ve her IP analizi bu kotadan bir sorgu harcar.`,
    quotaStaysVisible: true,
    links: [
      {
        label: "CrowdSec resmî yardım sayfası: CTI API Keys",
        href: "https://docs.crowdsec.net/u/console/ip_reputation/api_keys/",
      },
    ],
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
  // Not verified yet: what the key page looks like after signing in.
  zerobounce: {
    providerId: "zerobounce",
    signupUrl: "https://www.zerobounce.net/members/signin/register",
    keyUrl: "https://www.zerobounce.net/members/API",
    tip: "Kayıt için iş veya kendi alan adınıza ait e-posta gerekir; Gmail gibi ücretsiz adresler kabul edilmez.",
    quota: "Ücretsiz, ayda 100 doğrulama.",
  },
});
