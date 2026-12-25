/**
 * Threat-hunting query templates for one IOC: Splunk SPL (CIM field names),
 * Microsoft Sentinel / Defender KQL and Elastic KQL (ECS field names).
 * Templates only — field and table names differ per environment. The IOC is
 * escaped as a double-quoted string literal (\ and ") for every language.
 */
export type HuntLanguage = "splunk" | "kql" | "elastic";

export const HUNT_LANGUAGES: ReadonlyArray<{ id: HuntLanguage; label: string }> = [
  { id: "splunk", label: "Splunk (SPL)" },
  { id: "kql", label: "Microsoft Sentinel (KQL)" },
  { id: "elastic", label: "Elastic (KQL)" },
];

const q = (value: string) => `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;

export function huntQueries(ioc: string, iocType: string): Record<HuntLanguage, string> {
  const v = q(ioc);
  const t = iocType.toLowerCase();
  if (t === "ipv4" || t === "ipv6") {
    return {
      splunk: `index=* (src_ip=${v} OR dest_ip=${v})\n| stats count min(_time) as first_seen max(_time) as last_seen by src_ip, dest_ip, dest_port, sourcetype`,
      kql: `DeviceNetworkEvents\n| where RemoteIP == ${v} or LocalIP == ${v}\n| summarize count(), min(Timestamp), max(Timestamp) by DeviceName, RemoteIP, RemotePort`,
      elastic: `source.ip : ${v} or destination.ip : ${v}`,
    };
  }
  if (t === "domain") {
    return {
      splunk: `index=* (query=${v} OR dest=${v} OR url_domain=${v})\n| stats count by src, user, sourcetype`,
      kql: `DeviceNetworkEvents\n| where RemoteUrl has ${v}\n| summarize count() by DeviceName, InitiatingProcessFileName`,
      elastic: `dns.question.name : ${v} or url.domain : ${v}`,
    };
  }
  if (t === "url") {
    return {
      splunk: `index=* url=${v}\n| stats count by src, user, http_method, sourcetype`,
      kql: `DeviceNetworkEvents\n| where RemoteUrl == ${v}\n| summarize count() by DeviceName, InitiatingProcessAccountName`,
      elastic: `url.full : ${v}`,
    };
  }
  if (t === "md5" || t === "sha1" || t === "sha256") {
    const kqlField = t === "md5" ? "MD5" : t === "sha1" ? "SHA1" : "SHA256";
    return {
      splunk: `index=* (file_hash=${v} OR ${t}=${v})\n| stats count by dest, file_name, file_path, user`,
      kql: `DeviceFileEvents\n| where ${kqlField} == ${v}\n| summarize count() by DeviceName, FileName, FolderPath`,
      elastic: `file.hash.${t} : ${v} or process.hash.${t} : ${v}`,
    };
  }
  if (t === "email") {
    return {
      splunk: `index=* (src_user=${v} OR sender=${v} OR recipient=${v})\n| stats count by recipient, subject`,
      kql: `EmailEvents\n| where SenderFromAddress == ${v} or RecipientEmailAddress == ${v}\n| summarize count() by RecipientEmailAddress, Subject`,
      elastic: `email.from.address : ${v} or email.to.address : ${v}`,
    };
  }
  return { splunk: `index=* ${v}`, kql: `search ${v}`, elastic: v };
}
