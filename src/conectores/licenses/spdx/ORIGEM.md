# Origin of the embedded SPDX license texts

These `.texto` files are the official license texts of the SPDX License List, embedded in the
`repoguard` binary so the `licenses` connector can recognize a project's `LICENSE` without any
external tool. The extension is deliberate: no scanner (including this connector) reads them as
repository content.

- Source: https://github.com/spdx/license-list-data, folder `text/`, file `<id>.txt`
- Tag: `v3.29.0` (SPDX License List 3.29.0, published 2026-09-16, the latest stable release when
  fetched on 2026-12-12)
- URL pattern: `https://raw.githubusercontent.com/spdx/license-list-data/v3.29.0/text/<id>.txt`
- Files are stored unchanged; the SHA-256 below is of the bytes as downloaded.

## Licensing of the data

The `license-list-data` repository has no `LICENSE` file at tag `v3.29.0`. Its `README.md` says that,
other than the README and related documentation, the data is generated from the `license-list-XML`
repository and points to the respective repositories for licensing information. `license-list-XML`
has no license file either, and `spdx.org/licenses` states no license for the list. The content is
the verbatim text of each license, which the SPDX project publishes for exactly this kind of reuse
(identifying licenses in other software). The project credits the SPDX License List in `NOTICE`
as a courtesy. See the task report for the full evidence.

## Files

| Id | SHA-256 | License page |
|---|---|---|
| 0BSD | e3f18c71e10d673590eb9856c1d79dd3b4b0d65404efb5e8584dbede7edd608b | https://spdx.org/licenses/0BSD.html |
| AGPL-3.0-only | d8a6cc31abc16b6748c7a21f21611f5a1ec33f67d22ca23d7da1c19b95496bee | https://spdx.org/licenses/AGPL-3.0-only.html |
| Apache-2.0 | 074e6e32c86a4c0ef8b3ed25b721ca23aca83df277cd88106ef7177c354615ff | https://spdx.org/licenses/Apache-2.0.html |
| BSD-2-Clause | f32fb3b417a194167cfad068223fc975ba96c5960513a10f66a3c28720aec1df | https://spdx.org/licenses/BSD-2-Clause.html |
| BSD-3-Clause | 5a93d5831e1297ab10fe643e1a631e83be392896da14ee2951285a79012df69d | https://spdx.org/licenses/BSD-3-Clause.html |
| BSL-1.0 | 84c6ef3ea9e3254a54d0acf5d3e0c61ae011b8fef7dd6940591cf060e6380a8f | https://spdx.org/licenses/BSL-1.0.html |
| CC-BY-4.0 | d557539df68e771cc1eedcc91d13f70fca930e508d11eedcafa4b15db49e3744 | https://spdx.org/licenses/CC-BY-4.0.html |
| CC-BY-SA-4.0 | cde7883b9050a1104f4ac19a1572aafd6e5d7323b68351aaf51fbf4beba54966 | https://spdx.org/licenses/CC-BY-SA-4.0.html |
| CC0-1.0 | a2010f343487d3f7618affe54f789f5487602331c0a8d03f49e9a7c547cf0499 | https://spdx.org/licenses/CC0-1.0.html |
| EPL-2.0 | 61616a4066701bc7888ad910de1633dbc55eb4d4d30d930feef55afb9492e33c | https://spdx.org/licenses/EPL-2.0.html |
| GPL-2.0-only | aaf135472f81c5b4a0dca9367e5bb5e9750032b5bebe5442b36e4c0a47430df3 | https://spdx.org/licenses/GPL-2.0-only.html |
| GPL-3.0-only | fb981668c18a279e285fc4d83fba1e836cc84dd4daa73c9697d3cfd2d8aca6e0 | https://spdx.org/licenses/GPL-3.0-only.html |
| ISC | 521c6f0ed8e64736684f89843d16a4df6b4b7449acbcfc6ca6630a3037ca8c53 | https://spdx.org/licenses/ISC.html |
| LGPL-2.1-only | 5749785c8bdefafcb5d798270ed0a967036fe2ca63dcedade1627565dfef81d2 | https://spdx.org/licenses/LGPL-2.1-only.html |
| LGPL-3.0-only | 996af0513df21f7496288951c41428a03c174e9e4a9d63665c57d670f845ccb1 | https://spdx.org/licenses/LGPL-3.0-only.html |
| MIT-0 | 59746d6285ffa44bfc7ecada352aa5d6a20dc8eab418a60ce091cc739012c135 | https://spdx.org/licenses/MIT-0.html |
| MIT | b05785f9f18e6716bab63424b11454513b9943a222595b70411009202fc592b5 | https://spdx.org/licenses/MIT.html |
| MPL-2.0 | 66a3107d5ad6a058aab753eaac2047ccb2ed0e39465dd0fe5844da3e300d5172 | https://spdx.org/licenses/MPL-2.0.html |
| OFL-1.1 | 8eea8287e5876b539670cadb82e99f9a7afddec6f6730811be1daf25d2e9bcfd | https://spdx.org/licenses/OFL-1.1.html |
| Unlicense | 0bdebfeda07d45dada625ae1317c6f833186e798b171d0db640bcf32e92a8240 | https://spdx.org/licenses/Unlicense.html |
| Zlib | bfb1112d49db5b1daecdfef24bd7e2f3ea0bafb33aa67aa0ab51e2bf8407c03d | https://spdx.org/licenses/Zlib.html |
