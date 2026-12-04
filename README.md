# Threat Intelligence Report: Server-Side Polymorphic Android InfoStealer (Frezrik-Jiagu / Flutter)

![Threat Type](https://shields.io)
![Framework](https://shields.io)
![Status](https://shields.io)

## 1. Executive Summary
In December 2026, an active Android spyware/infostealer distribution campaign targeting users in Malaysia was identified and analyzed. The threat actor utilizes a **server-side polymorphic dropper** hosted on Hong Kong infrastructure (`27.124.12.3`) that dynamically generates newly repacked APK payloads on every HTTP request to evade signature-based detection.

Static reverse engineering revealed that the malware leverages a modified version of the open-source **Frezrik Jiagu** packer (`AES-256-CBC` + `InMemoryDexClassLoader`) wrapped around a minimal **Flutter** decoy shell (`com.krrns.yjb`), requesting invasive permissions to harvest SMS OTPs, contacts, call logs, and media files.

---

## 2. Attack Infrastructure & Polymorphic Mechanism

* **Distribution Endpoint:** `http://27.124.12`
* **Hosting ASN / ISP:** `AS23724` / `CTG124-12-HK` (`CTG Server Ltd.` / `RACKIP CONSULTANCY PTE. LTD.`, Hong Kong)
* **Evasion Technique:** Upon each download request, the server dynamically assigns a randomized 10-character filename (e.g., `TFP6gMQmxY.apk`, `wQnHDULFcQ.apk`, `hvjprkohLJ.apk`) and signs the package with an automated, freshly generated self-signed X.509 certificate.

---

## 3. Technical & Reverse Engineering Findings

### 3.1 Packer & In-Memory DEX Loading (`libjiagu_64.so`)
* **Packer Family:** `com.frezrik.jiagu.StubApp` (supporting `armeabi-v7a`, `arm64-v8a`, `x86`, and `x86_64`).
* **Encryption Scheme:** Analysis of native symbols (`AES_CBC_decrypt_buffer`, `AES_init_ctx_iv` from `tiny-AES-c`) alongside `assets/jiagu_config` confirmed **AES-256-CBC** encryption using per-build randomized keys:
  ```json
  {
      "key": "5LIbDSUl7wdP0skwhjCzbBKlANbtNCxq",
      "salt": "7qjyuiIqzym82uqK"
  }
  ```
* **Fileless Execution:** The encrypted payload is embedded within a full-sized `12.7 MB` `classes.dex` container (with recalculated header checksums) and decrypted directly into memory via `dalvik/system/InMemoryDexClassLoader` (`Anonymous-DexFile`), leaving no plaintext DEX artifacts on disk.

### 3.2 Invasive Permissions & Decoy Architecture
* **Minimalist Flutter Shell:** Inspection of `flutter_assets` showed no legitimate UI resources beyond `fluttertoast`, indicating a pure background harvester / WebView lure.
* **Persistent Tracking:** Registers `com.lyokone.location.FlutterLocationService` for continuous background geolocation.
* **High-Risk Permissions Requested:**
  * `android.permission.READ_SMS` (SMS OTP interception)
  * `android.permission.READ_CONTACTS` & `READ_CALL_LOG` / `WRITE_CALL_LOG` (Contact harvesting & call log manipulation)
  * `android.permission.READ_MEDIA_IMAGES` (Photo gallery exfiltration)
  * `android.permission.ACCESS_FINE_LOCATION` (Precise GPS tracking)

---

## 4. Indicators of Compromise (IOCs)

| Indicator Type | Value | Description |
| :--- | :--- | :--- |
| **Distribution URL** | `http://27.124.12` | Server-side polymorphic APK dropper |
| **Server IP** | `27.124.12.3` | Hosted in Hong Kong (`CTG124-12-HK`) |
| **Sample SHA-256** | `4b022f93582d5fe2abab93ae8d049d799f520f63c4df7335b103e423f428a311` | `hvjprkohLJ.apk` (`23,957,833` bytes) |
| **Sample MD5** | `6e430a416c4fb94a0d94b64ad642567e` | `hvjprkohLJ.apk` |
| **Package Name** | `com.krrns.yjb` | Internal Android package identifier |
| **Cert Serial** | `d45427412362b0e25350a8f9c6ad04ce5885229e` | Automated self-signed cert (`CN=SHJ7HS`, `O=67JUTN5JVQ`) |
| **Cert SHA-256** | `59:DA:F5:D3:5F:C4:9A:4B:F8:B2:4F:E7:78:1E:9A:76:DB:4E:70:4E:3A:BB:C2:F0:F7:08:3E:22:67:1D:3D:56` | Signing certificate fingerprint |

---

## 5. Detection (YARA Rule)

The custom YARA rules provided in [`Android_TrojanSpy_FrezrikFlutter.yar`](./Android_TrojanSpy_FrezrikFlutter.yar) detect both the polymorphic APK container and the native `AES-256-CBC` memory loader (`libjiagu*.so`).

### Usage Example
```bash
yara -s Android_TrojanSpy_FrezrikFlutter.yar target_sample.apk
```

### Verified Detection Output
```text
Android_Packer_Frezrik_Jiagu_Native_Loader libjiagu_64.so
0x0:\(elf_magic: 7F 45 4C 46 0x32bbe:\)stub_class: com/frezrik/jiagu/StubApp
0x32de7:\$mem_loader: dalvik/system/InMemoryDexClassLoader
0x32b4f:\$config_name: jiagu_config
0x5c23:\$aes_func1: AES_CBC_decrypt_buffer
0x5cb6:\$aes_func2: AES_init_ctx_iv
```

---

## 6. Responsible Disclosure & Mitigation
All extracted IOCs, encrypted malware samples, and infrastructure details have been responsibly reported to **CyberSecurity Malaysia (Cyber999)** and the upstream hosting abuse teams (`CTG Server Ltd.` / `RACKIP`).
---

## 🛡️ Responsible Disclosure & Response Timeline

To mitigate potential harm to end-users, the Indicators of Compromise (IOCs) and technical findings from this analysis were formally reported to Malaysia's national incident response center and relevant infrastructure abuse teams.

* **2026-12-02:** Submitted full threat intelligence report, sample hashes, and C2 infrastructure IOCs to **Malaysia Computer Emergency Response Team (MyCERT / Cyber999)** under CyberSecurity Malaysia and relevant abuse contacts.
* **2026-12-04:** Received official confirmation from **MyCERT** (Reference ID: `MyCERT-2026120110165`) confirming that the report was validated and action was taken to notify and advise the respective parties.

> *Disclaimer: This repository is published strictly for educational, threat intelligence sharing, and defensive research purposes.*
