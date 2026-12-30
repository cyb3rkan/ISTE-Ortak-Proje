# IOC Enricher — Belgeler / Documentation

| Dil / Language | Başlangıç / Start here |
|---|---|
| Türkçe | [docs/tr/README.md](tr/README.md) |
| English | [docs/en/README.md](en/README.md) |

```
docs/
├── en/                    # English
│   ├── architecture/ features/ scoring/ providers/ cli/ security/ tests/
│   ├── web/               # Web API and authentication reference
│   └── development/       # contributing, testing and CI
├── tr/                    # Türkçe
│   ├── architecture/ features/ scoring/ providers/ cli/ security/ tests/
│   ├── troubleshooting/   # ağ bağlantı sorunları
│   └── development/       # katkı, test rehberi
├── superpowers/specs/     # kodun gönderme yaptığı iki tasarım kararı
└── SECRET_MANAGEMENT.md   # handling and rotating secrets
```

`tr/` ayrıca iki API sözleşmesi içerir / `tr/` also holds two API contracts:
[hesaplar](tr/security/accounts-api-contract.md),
[CrowdSec](tr/providers/crowdsec-api-contract.md).
