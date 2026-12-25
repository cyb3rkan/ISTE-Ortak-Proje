/**
 * Official provider mark in an app-icon tile (same size and radius for every
 * brand, a soft glow in the brand colour) so the different logos sit together
 * on the dark glass UI. Files are bundled (CSP: img-src 'self' data:); see
 * src/assets/providers/README.md for sources and the trademark note.
 */
import abuseipdb from "@/assets/providers/abuseipdb.png";
import greynoise from "@/assets/providers/greynoise.png";
import otx from "@/assets/providers/otx.png";
import shodan from "@/assets/providers/shodan.png";
import virustotal from "@/assets/providers/virustotal.svg";
import zerobounce from "@/assets/providers/zerobounce.png";
import type { ProviderId } from "@/lib/providerCatalog";

interface LogoStyle {
  src: string;
  /** Tile colour matching the logo's own background. */
  tile: string;
  /** Brand glow, "r g b". */
  glow: string;
}

const LOGOS: Readonly<Record<ProviderId, LogoStyle>> = {
  virustotal: { src: virustotal, tile: "#ffffff", glow: "11 77 218" },
  abuseipdb: { src: abuseipdb, tile: "#ffffff", glow: "239 68 68" },
  shodan: { src: shodan, tile: "#000000", glow: "190 60 70" },
  otx: { src: otx, tile: "#0b0b14", glow: "132 204 22" },
  greynoise: { src: greynoise, tile: "#111111", glow: "200 200 200" },
  zerobounce: { src: zerobounce, tile: "#ffffff", glow: "250 204 21" },
};

interface ProviderLogoProps {
  /** Catalogue id; unknown providers get a lettered tile. */
  id: ProviderId | null;
  name: string;
  size?: number;
}

export function ProviderLogo({ id, name, size = 42 }: ProviderLogoProps) {
  const logo = id ? LOGOS[id] : null;
  return (
    <span
      aria-hidden="true"
      className="grid shrink-0 place-items-center overflow-hidden rounded-xl"
      style={{
        width: size,
        height: size,
        background: logo?.tile ?? "rgb(99 102 241 / 0.18)",
        boxShadow: `0 0 0 1px rgb(255 255 255 / 0.10), 0 6px 18px rgb(${logo?.glow ?? "99 102 241"} / 0.28)`,
      }}
    >
      {logo ? (
        <img src={logo.src} alt="" width={size} height={size} className="h-[78%] w-[78%] object-contain" />
      ) : (
        <span className="text-sm font-bold text-indigo-100">{name.trim().charAt(0).toUpperCase() || "?"}</span>
      )}
    </span>
  );
}
