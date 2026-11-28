<div align="center">

<img src="docs/icon-512.png" alt="Echchara logo" width="112" />

# Echchara · ಎಚ್ಚರ

### Scam shield for Karnataka. Warns you **before** you click, pay or share a code, in Kannada and English.

<p>
  <a href="https://nroboai.github.io/echchara/"><img src="https://img.shields.io/badge/Open_the_website-132A55?style=for-the-badge&logo=googlechrome&logoColor=white" alt="Open the website" height="42" /></a>
  &nbsp;
  <a href="https://github.com/Nroboai/echchara/releases/latest/download/Echchara.apk"><img src="https://img.shields.io/badge/Download_Android_app-1F8A4C?style=for-the-badge&logo=android&logoColor=white" alt="Download the Android app" height="42" /></a>
</p>

<p>
  <img src="https://img.shields.io/github/v/release/Nroboai/echchara?label=app&color=132A55" alt="Latest app release" />
  <img src="https://img.shields.io/badge/Android-10%2B-1F8A4C?logo=android&logoColor=white" alt="Android 10 or newer" />
  <img src="https://img.shields.io/badge/languages-Kannada%20%C2%B7%20English%20%2B4-C0392B" alt="Kannada, English and 4 more" />
  <img src="https://img.shields.io/badge/size-2%20MB-555" alt="About 2 MB" />
  <img src="https://img.shields.io/badge/Build4Karnataka%202026-PS4-F39C12" alt="Build4Karnataka 2026, PS4" />
</p>

**Built for Build4Karnataka 2026 · PS4: AI-Powered Phishing and Online Fraud Detection**

</div>

<table>
  <tr>
    <td width="66%"><img src=".github/assets/check.png" alt="A fake BESCOM power-cut SMS marked Dangerous, 90 out of 100, with the reasons" /></td>
    <td width="34%"><img src=".github/assets/mobile-kn.png" alt="The home page in Kannada on a phone" /></td>
  </tr>
  <tr>
    <td><img src=".github/assets/analysis.png" alt="Detailed analysis of a link: redirect chain, domain age, DNS and page inspection" /></td>
    <td valign="top"><br /><b>Check anything</b>: SMS, WhatsApp, email, links, websites, screenshots, QR codes and job offers.<br /><br /><b>Live link inspection</b>: follows every redirect, checks domain age and DNS, and reads the real page.<br /><br /><b>Listen in Kannada or English</b>: every result is read aloud.</td>
  </tr>
</table>

## Get it

| | |
|---|---|
| 🌐 **Website** | **https://nroboai.github.io/echchara/** — no install. Check SMS, WhatsApp messages, emails, links, websites, screenshots, QR codes and job offers, plus the Learn & Play scam simulator. Reads **Kannada, English, Hindi, Tamil, Telugu and Malayalam**, including messages that mix them with English. Source: [`docs/index.html`](docs/index.html). |
| 📱 **Android app** | **[⬇ Echchara.apk](https://github.com/Nroboai/echchara/releases/latest/download/Echchara.apk)** (Android 10 or newer, about 2 MB). Warns about scam SMS and calls in real time, on the phone. [All releases](https://github.com/Nroboai/echchara/releases) |
| 🔊 **Voice help** | The **Listen** button reads every page and result aloud, and **Speak the message** lets someone say a message instead of typing it. 215 recorded clips each in Kannada and English (`docs/voice/`), so it works on every phone, even without a Kannada voice installed. |
| 🔎 **Live inspector** | A small Cloudflare Worker ([`worker/`](worker/)) opens links safely on a server: it follows redirects, reads the page (OTP or card forms, fake brands, APK downloads, betting content) and checks domain age and DNS. Sites it cannot check are shown as **Unverified**, never as safe. |

## What it does

| Feature | How it works |
|---|---|
| **Call Shield** | When a number that is **not in your contacts** calls, a pop-up appears over the call screen. After you answer (on speaker), the caller's words are turned into text and every sentence is checked. If the call turns into fraud, the pop-up turns red: *"Likely fraud call · posing as MESCOM · Hang up now"*. |
| **SMS Shield** | Every incoming SMS is checked automatically. Scams such as fake KYC, UPI collect requests, power-cut threats and job offers trigger a warning notification. |
| **Check a message** | Paste any message or link, or share a WhatsApp message to Echchara, and get a verdict with the reasons and what to do next. |
| **Payment pause** (Phone Shield) | During a call from an unknown number, and for 20 minutes after a scam call, SMS or chat, opening GPay, PhonePe, Paytm, BHIM or a bank app first shows *"Pause before you pay"* with **Call 1930**. "Continue" unlocks after 5 seconds, to break the scammer's rush. |
| **Screen-share guard** (Phone Shield) | The same pause appears before AnyDesk, TeamViewer QuickSupport, RustDesk or AirDroid opens during an unknown call or after a scam warning. |
| **Chat check** (Phone Shield) | With notification access, WhatsApp, Telegram, Instagram, Messenger, Signal and Gmail messages go through the same engine, including `.apk` files sent as wedding invitations or bills. |
| **App check** (Phone Shield) | Flags newly installed apps from outside an app store that can read SMS or notifications, use Accessibility or become a device admin, with an **Uninstall** button. **Check my apps now** scans the whole phone. |
| **SIM alarm** (Phone Shield) | If the SIM loses service while Wi-Fi still works, which is what a SIM swap looks like from the phone, Echchara warns you: after about 90 seconds if a SIM or eSIM scam was flagged in the last 6 hours, otherwise after 15 minutes. |
| **OTP warning** | If an OTP arrives while you are on a call with an unknown number, the Call Shield pop-up turns red: *"Don't read out this OTP"*. |
| **Family code word** | When a call or message claims to be a relative or your boss, the warning reminds you to call back on the saved number or ask for your family code word. The Protection tab helps you message your family to set one. |
| **First-hour kit** | Lost money or shared an OTP? A checklist with 1930, your bank, cybercrime.gov.in, removing the caller's app, keeping evidence and reporting on Chakshu. |
| **Alerts** | A history of every suspicious SMS, chat, call and risky app that Echchara caught. |
| **Learns from you** | "Was this right?" feedback retrains the on-device classifier. |
| **Report it** | Scam alerts in the app and on the website have **Report on Chakshu**: the message is copied and the government's Chakshu portal (Sanchar Saathi) opens, ready to paste. |

## How it decides

1. **Pattern engine**: 24 scam rules written for Karnataka (ESCOM power cuts, guarantee-scheme fees, Gulf job visas, e-challan APKs, digital arrest, UPI collect requests, KYC/PAN, fake investment and trading groups, .apk files sent as wedding invitations or bills, eSIM and SIM-swap requests, money-mule recruitment and "boss" impersonation), plus a link analyser that catches look-alike domains, misspellings, fake addresses placed in front of the real domain, IP links, risky domain endings and app downloads. It trusts RBI's `.bank.in` bank domains and checks that investment payments go to SEBI's `@valid` UPI IDs.
2. **ML classifier** (website): a logistic-regression model trained on 4,460 messages from the public UCI SMS Spam Collection plus Karnataka and Indian-language examples. On 1,114 real SMS it never saw: 98.1% accuracy, 0.7% false alarms. The Android app uses a Naive Bayes model on the same features.
3. **Explanation engine**: a plain-language summary in Kannada or English, the scam type, and who the scammer is pretending to be.

Message text never leaves the device, and Echchara stores no audio. Link checks send only the web address to the Echchara inspector, and domain names to Google Public DNS and rdap.org. Speech-to-text uses the phone's speech recognition service, which on many phones works online unless offline speech packs are installed.

**Phone Shield permissions.** *Usage access* lets Echchara see which app comes to the front, and it only looks during an unknown call or in the 20 minutes after a scam warning. *Notification access* is used only for the chat and mail apps listed above. *See all apps* is used by the app check. Everything stays on the phone.

## Install

1. Open the download link above on an Android phone.
2. If Android asks, allow installing apps from your browser, then tap **Install** (and **Install anyway** if Play Protect warns, because the app is not on the Play Store yet).
3. Open Echchara and tap **Turn on** for every row on the **Protection** tab until it says **"You are protected"**.
4. Tap **Kannada power-cut call** under *Try Call Shield now* to see the pop-up in action.

If a permission says **"Restricted setting"**: Settings → Apps → Echchara → ⋮ → **Allow restricted settings**.

## Build from source

Open this folder in Android Studio, or run:

```
gradlew assembleRelease
```

The APK is written to `app/build/outputs/apk/release/`.

Every push that changes the app is also built by GitHub Actions: open **Actions → Build Android app → the latest run → Echchara-apk**. An APK built on a different computer is signed with a different key, so uninstall an older Echchara before installing it.

## Limits

- Android does not let regular apps hear call audio directly, so Call Shield works best with the call on **speaker**. Phone makers and telecom operators can build the same check in without this limit.
- Some phone makers block apps from opening screens from the background. Echchara then draws the pause as an overlay; if neither appears, allow Echchara to *display pop-up windows while running in the background* (Xiaomi, Redmi, POCO) or turn off battery optimisation for it.
- The SIM alarm can't tell a SIM swap from a place with no signal, so ordinary alarms come at most once every three days. After a SIM or eSIM scam warning it always warns.
- The training data is a small demo set; production training would use the UCI SMS Spam Collection, PhishTank and Kaggle phishing datasets plus 1930 complaint samples.
- Echchara gives guidance, not a guarantee. If you lost money, call **1930** or report at **cybercrime.gov.in**.
