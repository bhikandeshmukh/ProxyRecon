<div align="center">

# 🛰️ ProxyRecon

**An HTTP analysis & API reverse-engineering toolkit — deep inspection of a target URL's requests, built on Mitmproxy + FastAPI, packaged as a single executable.**

<br/>

<img src="https://img.shields.io/badge/Python-1e293b?style=for-the-badge&logo=python&logoColor=38bdf8" alt="Python" />
<img src="https://img.shields.io/badge/FastAPI-1e293b?style=for-the-badge&logo=fastapi&logoColor=38bdf8" alt="FastAPI" />
<img src="https://img.shields.io/badge/mitmproxy-1e293b?style=for-the-badge&logo=mitmproxy&logoColor=38bdf8" alt="mitmproxy" />
<img src="https://img.shields.io/badge/License-MIT-1e293b?style=for-the-badge&logoColor=22c55e" alt="MIT" />

</div>

---

## ✨ Features

- Automatic deep HTTP analysis of a target URL — **100% Python, no Node.js**
- `httpx` interceptor: header, cookie and body analysis, TLS inspection, tech fingerprinting and redirect tracking
- Mitmproxy deep interceptor (`mitmdump` subprocess) for HTTPS interception and real-time flow capture
- FastAPI backend with an embedded vanilla frontend, served on port 8000
- Ships as a single executable, with a PDF report generator for captured APIs

---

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

## 🛠️ Tech stack

<p align="center">
  <img src="https://skillicons.dev/icons?i=python,fastapi&theme=dark" alt="Stack" />
</p>

---

## 📄 License

Released under the [MIT License](LICENSE).
---

<div align="center">

<sub>Built by <b>Bhikan Deshmukh</b> — AI agents · e-commerce automation · dashboards · apps</sub>

<br/><br/>

<a href="mailto:thebhikandeshmukh@gmail.com"><img src="https://img.shields.io/badge/Email-1e293b?style=for-the-badge&logo=gmail&logoColor=38bdf8" alt="Email" /></a>
<a href="https://www.linkedin.com/in/bhikanbeshmukh/"><img src="https://img.shields.io/badge/LinkedIn-1e293b?style=for-the-badge&logo=linkedin&logoColor=38bdf8" alt="LinkedIn" /></a>
<a href="https://t.me/bhikan_deshmukh"><img src="https://img.shields.io/badge/Telegram-1e293b?style=for-the-badge&logo=telegram&logoColor=38bdf8" alt="Telegram" /></a>
<a href="https://github.com/bhikandeshmukh"><img src="https://img.shields.io/badge/GitHub-1e293b?style=for-the-badge&logo=github&logoColor=38bdf8" alt="GitHub" /></a>

</div>
