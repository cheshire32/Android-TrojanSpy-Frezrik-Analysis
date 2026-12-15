# Mobile Threat Intelligence & Android Malware Reverse Engineering

![Focus](https://shields.io)
![Tools](https://shields.io)
![Disclosure](https://shields.io)

This repository contains static reverse engineering write-ups, Indicators of Compromise (IOCs), custom decryption scripts, and multi-layer YARA detection rules for active Android TrojanSpy / InfoStealer campaigns analyzed in Malaysia.

---

## Analyzed Campaigns Index

| Case | Campaign / Packer Family | Key Technical Mechanisms | C2 / Dropper IOC | Artifacts & Detection |
| :--- | :--- | :--- | :--- | :--- |
| **Case 01** | **Frezrik-Jiagu + Flutter Stealer** (`hvjprkohLJ.apk`) | Server-side polymorphic dropper, `AES-256-CBC` (`tiny-AES-c`), fileless `InMemoryDexClassLoader`, background GPS & SMS harvesting. Reported to MyCERT (`MyCERT-2026120110165`). | `http://27.124.12` (Hong Kong) | [YARA Rule](./Android_TrojanSpy_FrezrikFlutter.yar) |
| **Case 02** | **iApp / Dex2C + OrangeSuper Stealer** (`近遇.APK`) | Polymorphic package/`.so` naming, Dex2C native virtualization (`i.app.applicationMain`), sensor anti-sandbox, custom stream-cipher C2 config, `NotificationListenerService` + `AES-128-ECB` exfiltration. Reported to AWS Trust & Safety (Case #179649765200118; Formal Investigation ID: P01M93SNEB6K1WR98WKNGF9NA95 — Under Investigation as of 2026-12-15) & MyCERT.| `http://52.195.168.49/api.php` (AWS Tokyo) | [Full Write-Up](./Writeup_iApp_OrangeSuper_Stealer.md) · [YARA Rule](./Android_TrojanSpy_iApp_OrangeSuper.yar) · [Decryptor](./decode_orangesuper.py) |

---

## Disclaimer & Responsible Disclosure
All samples were analyzed in isolated offline environments solely for defensive threat intelligence, detection engineering, and responsible disclosure to national CERT teams (MyCERT) and upstream hosting abuse providers. No live malware binaries are hosted in this repository.
