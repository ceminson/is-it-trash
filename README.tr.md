# is-it-trash

[![CI](https://github.com/ceminson/is-it-trash/actions/workflows/ci.yml/badge.svg)](https://github.com/ceminson/is-it-trash/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-B0180E.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-211B16.svg)](pyproject.toml)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20(stdlib)-54473D.svg)](is_it_trash/checks.py)

**`git push` oncesi repoyu denetleyen repo — ve CI'da kendi kendini `100/100` denetler.**

Sifir harici bagimlilik (yalniz Python 3.9+ standart kutuphanesi). GitHub'a yayinlamadan once en sik yapilan 8 rezilligi saniyeler icinde yakalar:
- Kacis verilmemis `&` yuzunden kirik gorunen SVG XML dosyalari ve bos cikan PNG ekran goruntuleri
- Unutulmus `.env`, API anahtarlari, `/Users/...` yerel bilgisayar yollari, TCKN/IBAN ve ozel yasakli liste sizintilari
- `README.md` icindeki kirik yerel dosya/resim baglantilari
- `ubuntu-latest` uzerinde Python `3.9` patlamasi, eksik `fail-fast: false` ve Windows UTF-8 stdio tuzaklari
- `git log` icinde unutulmus kisisel Gmail adresleri
- `README`'de *"sifir bagimlilik"* yazip `.py` icinde dis paket `import` eden yalanlari `ast` ile yakalama

[English README](README.md)

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/demo-terminal-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/demo-terminal.svg" />
    <img src="assets/demo-terminal.svg" alt="is-it-trash canli demo" width="880" />
  </picture>
</p>

## Hizli Baslangic
```bash
git clone https://github.com/ceminson/is-it-trash.git
cd is-it-trash

python3 install.py demo
python3 install.py audit /yol/repo-klasoru
python3 install.py install-hook /yol/repo-klasoru
python3 install.py install-skill
```

## Lisans
[MIT](LICENSE)
