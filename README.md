## Security Patches

Provides security patches for out-of-date Craft CMS installs.

> [!WARNING]
> This extension only attempts to mitigate high-severity vulnerabilities, and is not a substitute for keeping
> Craft CMS up-to-date. Maintaining a regular update cadence to ensure Craft CMS is kept up-to-date on a
> [supported version](https://craftcms.com/knowledge-base/supported-versions) is highly recommended.

## Compatibility

This extension is compatible with Craft CMS 3.6.0+, 4.0.0+, and 5.0.0+.

## Installation

To install, run the following command within a Craft 3/4/5 project:

```sh
composer require craftcms/security-patches:dev-main
```

> **Note**
> If you get the following prompt, make sure to answer `y`:
>
> ```sh
> yiisoft/yii2-composer contains a Composer plugin which is currently not in your allow-plugins config. See https://getcomposer.org/allow-plugins
> Do you trust "yiisoft/yii2-composer" to execute code and wish to enable it now? (writes "allow-plugins" to composer.json)
> ```

## Mitigated Security Advisories

- `GHSA-vr5f-x4ch-vcpx` (SQL injection)
  - Affects Craft CMS 4.0.0 – 4.18.9 and 5.0.0 – 5.12.5
  - Fixed in Craft CMS 4.18.10 and 5.12.6
- `GHSA-fq7x-r2p3-q6vp` (SQL injection)
  - Affects Craft Commerce 4.0.0 – 4.12.4 and 5.0.0 – 5.7.9
  - Fixed in Craft Commerce 4.12.5 and 5.7.10
- `GHSA-mjj9-pjh4-r48g` (SQL injection)
  - Affects Craft CMS 4.0.0 – 4.18.9 and 5.0.0 – 5.12.5
  - Fixed in Craft CMS 4.18.10 and 5.12.6
- `GHSA-qcvp-ggx3-97r6` (SQL injection)
  - Affects Craft CMS 4.0.0 – 4.18.8 and 5.0.0 – 5.11.1
  - Fixed in Craft CMS 4.18.9 and 5.11.2
- `CVE-2025-32432` (RCE)
  - Affects Craft CMS 3.0.0 – 3.9.14, 4.0.0 – 4.14.14, and 5.0.0 – 5.6.16
  - Fixed in Craft CMS 3.9.15, 4.14.15, and 5.6.17
- `CVE-2024-56145`
  - Affects Craft CMS 3.0.0 – 3.9.13, 4.0.0 – 4.13.1, and 5.0.0 – 5.5.1
  - Fixed in Craft CMS 3.9.14, 4.13.2, and 5.5.2
