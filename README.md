<p align="center"><img src="assets/header.svg" width="100%" alt="PROXYRECON — An HTTP analysis &amp; API reverse-engineering toolkit — deep inspection of a target URL's requests, built on Mitmproxy + FastAPI, packaged as a single executable." /></p>

<div align="center">

**An HTTP analysis & API reverse-engineering toolkit — deep inspection of a target URL's requests, built on Mitmproxy + FastAPI, packaged as a single executable.**

<br/>

<img src="https://img.shields.io/badge/Python-ea580c?style=for-the-badge&logo=python&logoColor=fff7ed" alt="Python" />
<img src="https://img.shields.io/badge/FastAPI-ea580c?style=for-the-badge&logo=fastapi&logoColor=fff7ed" alt="FastAPI" />
<img src="https://img.shields.io/badge/mitmproxy-ea580c?style=for-the-badge&logo=mitmproxy&logoColor=fff7ed" alt="mitmproxy" />
<img src="https://img.shields.io/badge/License-MIT-ea580c?style=for-the-badge&logoColor=fff7ed" alt="MIT" />

</div>

<img src="assets/divider.svg" width="100%" alt="" />

## ✨ Features

- Automatic deep HTTP analysis of a target URL — **100% Python, no Node.js**
- `httpx` interceptor: header, cookie and body analysis, TLS inspection, tech fingerprinting and redirect tracking
- Mitmproxy deep interceptor (`mitmdump` subprocess) for HTTPS interception and real-time flow capture
- FastAPI backend with an embedded vanilla frontend, served on port 8000
- Ships as a single executable, with a PDF report generator for captured APIs

---

<img src="assets/divider.svg" width="100%" alt="" />

## 🚀 Getting started

```bash
cd backend
pip install -r requirements.txt
python main.py        # or use run.bat / start.sh / start.ps1
# then open http://localhost:8000
```

A single-file executable can be built with `python build_exe.py`.

> Use only on systems and services you own or are authorized to test.

---

<img src="assets/divider.svg" width="100%" alt="" />

## 🛠️ Tech stack

<p align="center">
  <img src="https://skillicons.dev/icons?i=python,fastapi&theme=light" alt="Stack" />
</p>

---

<img src="assets/divider.svg" width="100%" alt="" />

## 📄 License

Released under the [MIT License](LICENSE).

<p align="center"><img src="assets/footer.svg" width="100%" alt="" /></p>
